"""Local-only, single-user read-only RAM viewer. No cloud write operations."""
import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

SERVICES = {
    'sts': ('2015-04-01', {'GetCallerIdentity'}),
    'ram': ('2015-05-01', {'ListPoliciesForUser', 'ListGroupsForUser',
                          'ListPoliciesForGroup', 'GetPolicy', 'GetPolicyVersion'}),
    'resourcemanager': ('2020-03-31', {'ListPolicyAttachments'}),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def client():
    key, secret = subprocess.check_output([
        '/usr/bin/security', 'find-generic-password', '-s', 'safe.aliyun.ram.audit',
        '-a', 'safe-reader', '-w'], stderr=subprocess.DEVNULL).strip().split(b':', 1)

    def call(service, action, **params):
        version, allowed = SERVICES[service]
        if action not in allowed:
            raise ValueError('unsupported')
        params.update(Format='JSON', Version=version, Action=action, AccessKeyId=key.decode(),
                      SignatureMethod='HMAC-SHA1', SignatureVersion='1.0',
                      Timestamp=datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
                      SignatureNonce=str(uuid.uuid4()))
        query = urllib.parse.urlencode(sorted(params.items()), quote_via=urllib.parse.quote)
        message = 'GET&%2F&' + urllib.parse.quote(query, safe='')
        sig = hmac.new(secret + b'&', message.encode(), hashlib.sha1).digest()
        url = 'https://' + service + '.aliyuncs.com/?' + query
        url += '&Signature=' + urllib.parse.quote_from_bytes(base64.b64encode(sig), safe='')
        with urllib.request.build_opener(NoRedirect).open(url, timeout=12) as response:
            return json.load(response)
    return call


def inventory(call):
    identity = call('sts', 'GetCallerIdentity')
    arn = identity['Arn'].split(':')[-1]
    if not arn.startswith('user/'):
        raise ValueError('RAM user required')
    user = arn[5:]
    warnings, items = [], {}

    def entries(action, field, item, **params):
        while True:
            page = call('ram', action, **params)
            yield from page[field].get(item, [])
            if str(page.get('IsTruncated')).lower() != 'true':
                return
            params['Marker'] = page['Marker']

    def add(row, source, scope):
        key = (row['PolicyType'], row['PolicyName'])
        p = items.setdefault(key, dict(type=key[0], name=key[1], sources=[],
                                       description=row.get('Description', '')))
        p['sources'].append(dict(source=source, scope=scope, date=row.get('AttachDate', '')))

    groups = []
    try:
        groups = [x['GroupName'] for x in entries('ListGroupsForUser', 'Groups', 'Group', UserName=user)]
    except Exception:
        warnings.append('用户组查询失败，继承授权可能缺失')
    for kind, name in [('User', user)] + [('Group', g) for g in groups]:
        source = '直接授权' if kind == 'User' else '用户组 · ' + name
        try:
            for row in entries('ListPoliciesFor' + kind, 'Policies', 'Policy', **{kind+'Name': name}):
                add(row, source, '账号级')
        except Exception:
            warnings.append(source + ' 查询失败')
        try:
            page = 1
            while True:
                data = call('resourcemanager', 'ListPolicyAttachments', PrincipalType='IMS'+kind,
                            PrincipalName=name, PageNumber=page, PageSize=100)
                for row in data['PolicyAttachments'].get('PolicyAttachment', []):
                    if (row['PrincipalType'] == 'IMS'+kind and
                            row['PrincipalName'].split('@')[0] == name and
                            row['ResourceGroupId'].startswith('rg-')):
                        add(row, source, row['ResourceGroupId'])
                if page * int(data['PageSize']) >= int(data['TotalCount']):
                    break
                page += 1
        except Exception:
            warnings.append(source + ' 的资源组授权未核实')

    def detail(p):
        params = dict(PolicyType=p['type'], PolicyName=p['name'])
        try:
            meta = call('ram', 'GetPolicy', **params)['Policy']
            p.update(version=meta['DefaultVersion'], description=meta.get('Description') or p['description'])
            doc = call('ram', 'GetPolicyVersion', VersionId=p['version'], **params)['PolicyVersion']['PolicyDocument']
            if isinstance(doc, str):
                doc = json.loads(doc if doc.lstrip().startswith('{') else urllib.parse.unquote(doc))
            p['document'] = doc
        except Exception:
            warnings.append(p['name'] + ' 策略正文未读取')
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(detail, items.values()))
    return dict(user=user, groups=groups, policies=list(items.values()), warnings=warnings,
                time=datetime.datetime.now(datetime.timezone.utc).isoformat())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body, mime, cookie=False):
        self.send_response(status)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Length', str(len(body)))
        if cookie:
            self.send_header('Set-Cookie', 'safe_ram='+token+'; HttpOnly; SameSite=Strict; Path=/')
            self.send_header('Location', '/?role=developer#access')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if self.headers.get('Host') != host or self.headers.get('Origin', origin) != origin:
            return self.send(403, b'', 'text/plain')
        if path == '/start/'+token:
            return self.send(303, b'', 'text/plain', True)
        if 'safe_ram='+token not in self.headers.get('Cookie', '').split('; '):
            return self.send(403, '请通过本机启动窗口打开。'.encode(), 'text/plain')
        if path == '/':
            return self.send(200, Path(__file__).with_name('index.html').read_bytes(), 'text/html')
        if path == '/api/my-ram' and self.headers.get('X-Safe-Read') == '1':
            try:
                result = inventory(client())
            except Exception:
                return self.send(502, b'{}', 'application/json')
            return self.send(200, json.dumps(result).encode(), 'application/json')
        return self.send(404, b'', 'text/plain')

    def do_HEAD(self):
        if self.path.split('?')[0] == '/':
            return self.do_GET()
        self.send_error(405)


if __name__ == '__main__':
    if '--check' in sys.argv:
        data = inventory(client())
        print(len(data['policies']), 'policies;', len(data['groups']), 'groups;', data['warnings'])
    else:
        host = '127.0.0.1:8765'
        origin = 'http://' + host
        token = secrets.token_urlsafe(32)
        with ThreadingHTTPServer(('127.0.0.1', 8765), Handler) as server:
            subprocess.run(['/usr/bin/open', origin+'/start/'+token], check=True)
            server.serve_forever()
