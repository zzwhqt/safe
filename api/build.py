"""Compile the two marked tables in the development manual. Python 3.9+."""
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANUAL = HERE.parent / '成员职责开发设计.md'
OUTPUT = HERE / 'openapi.json'
SCHEMAS = '#/components/schemas/'
PRIMITIVES = {
    'id': dict(type='string', minLength=1, maxLength=256, pattern=r'^[^\s]+$'),
    'text': dict(type='string', minLength=1, maxLength=4096, pattern=r'\S'),
    'n': dict(type='integer', minimum=0, maximum=9007199254740991),
    'pos': dict(type='integer', minimum=1, maximum=9007199254740991),
    'time': dict(type='string', format='date-time'),
    'hash': dict(type='string', pattern='^[a-f0-9]{64}$'),
    'jsonText': dict(type='string', maxLength=131072),
    'bool': dict(type='boolean'),
}


def rows(doc, name):
    start, end = (f'<!-- {prefix}contract-{name} -->' for prefix in ('', '/'))
    section = doc.split(start)[1].split(end)[0]
    for line in section.strip().splitlines()[2:]:
        yield [part.strip() for part in line.strip('|').split('|')]


def schema(kind):
    if kind.endswith('[]'):
        return dict(type='array', items=schema(kind[:-2]))
    if '/' in kind:
        return dict(type='string', enum=kind.split('/'))
    if kind in PRIMITIVES:
        return PRIMITIVES[kind].copy()
    return {'$ref': SCHEMAS + kind}


def fields(spec):
    for item in spec.split():
        key, kind = item.split(':')
        yield key.rstrip('?'), not key.endswith('?'), schema(kind)


def model(spec):
    props, required = {}, []
    for key, must, value in fields(spec):
        if key in props:
            raise ValueError(key)
        props[key] = value
        if must:
            required.append(key)
    return dict(type='object', properties=props, required=required, additionalProperties=False)


def require_if(field, value, *names):
    return {'if': {'properties': {field: {'const': value}}},
            'then': {'required': list(names)}}


def constraints(models):
    traffic = models['DeliveryOssTraffic']['properties']
    traffic['bytes']['description'] = '内网拉取字节数，含补发前的累计值。未接入、尚未签发或尚无有效读数时省略。'
    traffic['since']['description'] = '统计起点，Unix 毫秒'
    traffic['through']['description'] = '统计截止时间，Unix 毫秒'
    for key in ['Decision', 'Approval']:
        models[key]['allOf'] = [require_if('decision', 'reject', 'note')]
    models['Approval']['allOf'] += [
        require_if('decision', 'approve', 'expiry'),
        {'if': {'required': ['expiry'], 'properties': {'expiry': {'const': 'fixed'}}},
         'then': {'required': ['expiresAt']}, 'else': {'not': {'required': ['expiresAt']}}},
        {'if': {'properties': {'decision': {'const': 'reject'}}}, 'then': {'not': {'required': ['expiry']}}}]
    models['Onboard']['allOf'] = [
        require_if('mode', 'link', 'ramIdentityId'),
        {'if': {'properties': {'mode': {'const': 'create'}}}, 'then': {'not': {'required': ['ramIdentityId']}}}]
    models['Roster']['anyOf'] = [{'properties': {key: {'minItems': 1}}} for key in ('add', 'remove')]
    models['MarkRead']['oneOf'] = [{'required': [key]} for key in ('ids', 'through')]
    models['Meter']['allOf'] = [require_if('kind', 'written', 'objectRef', 'objectVersion',
                                          'destinationId', 'bytes', 'evidenceRef')]
    for key, names in {'Rule': ['actions', 'resources'], 'BatchInput': ['sources', 'destinations', 'manifests'],
                       'GroupInput': ['identityIds', 'rules'], 'MarkRead': ['ids']}.items():
        for name in names:
            models[key]['properties'][name]['minItems'] = 1
    for key in ('Roster', 'GroupInput', 'ProjectInput', 'BatchInput', 'Rule'):
        for prop in models[key]['properties'].values():
            if prop.get('type') == 'array':
                prop['uniqueItems'] = True


def param(name, where, required, value):
    return {'name': name, 'in': where, 'required': required, 'schema': value}


def content(name):
    return {'content': {'application/json': {'schema': schema(name)}}}


def build():
    doc = MANUAL.read_text(encoding='utf-8')
    models = {name: model(spec) for name, spec in rows(doc, 'types')}
    constraints(models)
    paths = {}
    statuses = dict(zip('400 401 403 404 409 422 429 503'.split(),
                        '参数错误 未认证 权限不足 不可见 冲突 业务约束 限流 依赖不可用'.split()))
    trace = {'X-Request-Id': {'schema': schema('id')}}
    schemes = {'session': {'type': 'apiKey', 'in': 'cookie', 'name': '__Host-safe'},
               'service': {'type': 'mutualTLS'}}
    for route, audience, body, result, description in rows(doc, 'ops'):
        method, path = route.split()
        internal = path.startswith('/internal/')
        if not internal:
            path = '/api' + path
        params = [param(key, 'path', True, schema('id')) for key in re.findall(r'{(\w+)}', path)]
        code, output = result.split()
        if output.endswith('[]') or output == 'Inbox':
            if output != 'Inbox':
                name = output[:-2] + 'Page'
                models[name] = model('items:' + output + ' nextCursor?:text')
                output = name
            params.extend([param('cursor', 'query', False, schema('id')),
                           param('limit', 'query', False, dict(type='integer', minimum=1, maximum=100, default=20))])
        if method != 'GET':
            params.append(param('Idempotency-Key', 'header', True, schema('id')))
            if not internal:
                params.append(param('X-CSRF-Token', 'header', True, schema('id')))
        if body.startswith('?'):
            for key, required, value in fields(body[1:]):
                if key == 'query':
                    value['maxLength'] = 100
                params.append(param(key, 'query', required, value))
        success = {'description': description}
        if output != '-':
            success.update(content(output))
        success['headers'] = trace
        responses = {code: success}
        for err in statuses:
            responses[err] = {'$ref': '#/components/responses/E' + err}
        op = {'summary': description, 'description': '可操作主体：' + audience,
              'operationId': method.lower() + '_' + re.sub('[^a-zA-Z0-9]+', '_', path).strip('_'),
              'tags': [path.split('/')[2]], 'x-audience': audience,
              'x-phase': 'deferred' if description.startswith('暂缓') else 'planned',
              'security': [{'service' if internal else 'session': []}],
              'parameters': params, 'responses': responses}
        if body != '-' and not body.startswith('?'):
            op['requestBody'] = {'required': True, **content(body)}
        if method.lower() in paths.setdefault(path, {}):
            raise ValueError(route)
        paths[path][method.lower()] = op
    traffic = paths['/api/deliveries/{batch}/oss-traffic']['get']
    traffic.update(operationId='deliveryOssTraffic', **{'x-phase': 'implemented'})
    errors = {}
    for status, text in statuses.items():
        headers = trace.copy()
        if status in ('429', '503'):
            headers['Retry-After'] = {'schema': schema('pos')}
        errors['E'+status] = {'description': text, 'headers': headers, **content('Error')}
    return {'openapi': '3.1.0', 'info': {'title': 'SAFE 后端接口设计（未上线）', 'version': '1.0.0-draft'},
            'paths': paths, 'components': {'schemas': models, 'securitySchemes': schemes, 'responses': errors}}


if __name__ == '__main__':
    OUTPUT.write_text(json.dumps(build(), ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
