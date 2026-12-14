"""Offline contract checks. No credentials, network requests or production imports."""
import json
import re
import unittest
from jsonschema import Draft202012Validator, FormatChecker
from openapi_spec_validator import validate
from build import build, MANUAL, OUTPUT


class Contract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = build()
        cls.routes = [(path, method, op) for path, methods in cls.spec['paths'].items()
                      for method, op in methods.items()]

    def test_openapi_and_sync(self):
        self.assertEqual(json.loads(OUTPUT.read_text(encoding='utf8')), self.spec)
        validate(self.spec)

    def test_authentication(self):
        for path, method, op in self.routes:
            internal = path.startswith('/internal/')
            with self.subTest(path=path, method=method):
                self.assertEqual(op['security'], [{'service' if internal else 'session': []}])
                self.assertTrue(op['x-audience'])
                self.assertTrue({'401', '403', '404', '409'} <= op['responses'].keys())
                if method != 'get':
                    headers = {p['name'] for p in op['parameters'] if p['in']=='header' and p['required']}
                    self.assertIn('Idempotency-Key', headers)
                    if not internal:
                        self.assertIn('X-CSRF-Token', headers)
                else:
                    self.assertNotIn('requestBody', op)
        self.assertNotIn('/api/my-ram', self.spec['paths'])

    def test_closed_inputs(self):
        schemas = self.spec['components']['schemas']
        seen = set()
        def check(node):
            if '$ref' in node:
                name = node['$ref'].split('/')[-1]
                if name not in seen:
                    seen.add(name)
                    check(schemas[name])
            if node.get('type') == 'array':
                check(node['items'])
            if node.get('type') == 'object':
                self.assertFalse(node['additionalProperties'])
                self.assertFalse({'actorId','tenantId','ownerId','reviewerId','approverId','accessKeySecret',
                                  'isAdmin','role','roles','applicantId'} & node['properties'].keys())
                for child in node['properties'].values():
                    check(child)
        for _, _, op in self.routes:
            if 'requestBody' in op:
                check(op['requestBody']['content']['application/json']['schema'])

    def schema(self, model):
        return Draft202012Validator({'components':self.spec['components'],
                                     '$ref':'#/components/schemas/'+model}, format_checker=FormatChecker())

    def test_documented_samples(self):
        section = MANUAL.read_text(encoding='utf8').split('### 联调样例与验收')[1].split('## 通用表单')[0]
        samples = re.findall(r'```json\n(.*?)\n```',section,re.S)
        self.assertEqual(len(samples),3)
        for name, sample in zip(['Roster','Request','Decision'],samples):
            self.schema(name).validate(json.loads(sample))

    def test_invalid_requests(self):
        base = dict(version=1, snapshot='a'*64, ticket='test', decision='approve')
        for name, payload in [
            ('Roster',dict(version=1,add=[],remove=[],reason='none')),
            ('Roster',dict(version=1,add=['a','a'],remove=[],reason='duplicate')),
            ('Roster',dict(version=1,add=['a'],remove=[],reason='  ')),
            ('Decision',dict(base, decision='reject')), ('Decision',dict(base,actorId='bad')),
            ('Decision',dict(base,version=0)), ('Approval',base),
            ('Approval',dict(base,expiry='completion',expiresAt='2026-12-14T12:00:00Z')),
            ('Approval',dict(base,expiry='fixed')), ('Approval',dict(base,expiry='fixed',expiresAt='2026-12-14')),
            ('Onboard',dict(mode='link',subject='abc',name='person',ticket='t')),
            ('MarkRead',dict(ids=['a'],through=2)), ('Meter',dict(runId='r',eventId='e',sequence=1,
             version=1,kind='written',recordedAt='2026-12-14T00:00:00Z'))]:
            with self.subTest(name=name,payload=payload):
                self.assertFalse(self.schema(name).is_valid(payload))
        self.schema('Approval').validate(dict(base,expiry='completion'))
        self.schema('Decision').validate(dict(base,decision='reject',note='超范围'))
