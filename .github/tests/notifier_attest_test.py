import base64
import copy
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / '.github/scripts/notifier-attest.py'
class NotifierAttestTest(unittest.TestCase):
    def test_only_exact_note_image_digest_v2_payload_and_signature_are_candidates(self):
        self.assertTrue(SCRIPT.exists(), 'post-approval exact-key attestation verifier must exist')
        spec = importlib.util.spec_from_file_location('attest', SCRIPT); api = importlib.util.module_from_spec(spec); spec.loader.exec_module(api)
        payload = {'critical': {'identity': {'docker-reference': api.RELEASE['image']}, 'image': {'docker-manifest-digest': api.RELEASE['digest']}, 'type': 'Google cloud binauthz container signature'}}
        occurrence = {'noteName': api.NOTE, 'resourceUri': api.IMAGE, 'kind': 'ATTESTATION', 'attestation': {'serializedPayload': base64.b64encode(json.dumps(payload).encode()).decode(), 'signatures': [{'publicKeyId': api.KEY_ID, 'signature': base64.b64encode(b'signature').decode()}]}}
        self.assertEqual(len(api.candidates([occurrence])), 1)
        for mutate in (lambda o: o.update(noteName='other'), lambda o: o.update(resourceUri='other'),
                       lambda o: o['attestation']['signatures'][0].update(publicKeyId=api.KEY_ID[:-1]+'1'),
                       lambda o: o['attestation'].update(serializedPayload='invalid!')):
            bad = copy.deepcopy(occurrence); mutate(bad)
            self.assertEqual(api.candidates([bad]), [])
        for key in ('docker-reference', 'docker-manifest-digest'):
            bad_payload = copy.deepcopy(payload)
            bad_payload['critical']['identity' if key == 'docker-reference' else 'image'][key] = 'wrong'
            bad = copy.deepcopy(occurrence); bad['attestation']['serializedPayload'] = base64.b64encode(json.dumps(bad_payload).encode()).decode()
            self.assertEqual(api.candidates([bad]), [])
        # ProtoJSON byte fields permit both base64 alphabets; malformed bytes
        # must not become signature candidates even before OpenSSL runs.
        for field in ('serializedPayload', 'signature'):
            for value in (None, 42, [], {}, '', 'a', 'Zg=', 'Zg===', 'Zg====', 'Zm=8', 'AA+_', 'Zg==\n', 'Zg==garbage', 'é', 'Zh=='):
                with self.subTest(field=field, value=value):
                    bad = copy.deepcopy(occurrence)
                    if field == 'signature': bad['attestation']['signatures'][0][field] = value
                    else: bad['attestation'][field] = value
                    self.assertEqual(api.candidates([bad]), [])
class NotifierAttestCallerTest(unittest.TestCase):
    """Drive the real verifier; only the external cloud service is replaced."""

    SECRET = 'SYNTHETIC_PRIVATE_NATIVE_ERROR_TOKEN'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.scripts = self.root / '.github/scripts'
        self.scripts.mkdir(parents=True)
        self.releases = self.root / '.github/releases'
        self.releases.mkdir()
        for name in ('notifier-attest.py', 'classify-terraform-plan.py'):
            shutil.copyfile(SCRIPT.with_name(name), self.scripts / name)
        release_path = SCRIPT.parent.parent / 'releases/notifier-8e5ce59.json'
        shutil.copyfile(release_path, self.releases / release_path.name)
        self.release = json.loads(release_path.read_text())
        self.work = self.root / 'work'
        self.work.mkdir(mode=0o700)
        self.plan = self.root / 'saved-plan'
        self.plan.write_bytes(b'confidential-saved-plan-fixture')
        self.proof = {'digest': self.release['digest'], 'binary': self.release['binary_sha256'],
                      'verified_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      'plan_sha256': hashlib.sha256(self.plan.read_bytes()).hexdigest()}
        (self.work / 'verified.json').write_text(json.dumps(self.proof))
        self.key = 'projects/craftedsignal-prod/locations/europe-west1/keyRings/craftedsignal-prod/cryptoKeys/binauthz-attestor-key/cryptoKeyVersions/2'
        self.note = 'projects/craftedsignal-prod/notes/craftedsignal-prod-attestor-note'
        private = self.root / 'fixture-private.pem'
        public = self.root / 'fixture-public.pem'
        subprocess.run(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(private)], check=True, capture_output=True)
        subprocess.run(['openssl', 'ec', '-in', str(private), '-pubout', '-out', str(public)], check=True, capture_output=True)
        payload = json.dumps({'critical': {'identity': {'docker-reference': self.release['image']},
                                          'image': {'docker-manifest-digest': self.release['digest']},
                                          'type': 'Google cloud binauthz container signature'}}).encode()
        signature = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(private)], input=payload, check=True, capture_output=True).stdout
        self.fixture = {'key': self.key, 'public': str(public), 'note': self.note,
                        'image': self.release['image'] + '@' + self.release['digest'],
                        'metadata': {'name': self.key, 'state': 'ENABLED', 'protectionLevel': 'HSM', 'algorithm': 'EC_SIGN_P256_SHA256'},
                        'occurrence': {'noteName': self.note, 'resourceUri': self.release['image'] + '@' + self.release['digest'], 'kind': 'ATTESTATION',
                                       'attestation': {'serializedPayload': base64.b64encode(payload).decode(),
                                                       'signatures': [{'publicKeyId': '//cloudkms.googleapis.com/v1/' + self.key,
                                                                       'signature': base64.b64encode(signature).decode()}]}}}
        fake = self.root / 'gcloud'
        fake.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
root = pathlib.Path(os.environ['FIXTURE_ROOT'])
fixture = json.loads((root / 'fixture.json').read_text())
args = sys.argv[1:]
with (root / 'calls.jsonl').open('a') as log: log.write(json.dumps(args)+'\\n')
if args[0] == 'beta':
    if not fixture.get('allow_beta') and not (fixture.get('beta_sign_installed') and args[1:5] == ['container','binauthz','attestations','sign-and-create']):
        print('The following components are required to run this command, but are not currently installed: [beta]', file=sys.stderr)
        sys.exit(19)
    args = args[1:]
operations = {('kms','keys','versions','describe'): 'metadata', ('kms','keys','versions','get-public-key'): 'public-key',
              ('container','binauthz','attestations','list'): 'list', ('container','binauthz','attestations','sign-and-create'): 'sign-and-create'}
operation = operations.get(tuple(args[:4]))
assert operation and '--quiet' in args and '--project=craftedsignal-prod' in args
if operation in ('list','sign-and-create'):
    assert '--artifact-url='+fixture['image'] in args
    if operation == 'list': assert '--filter=noteName='+fixture['note'] in args and '--format=json' in args
    else: assert '--note='+fixture['note'] in args and '--keyversion='+fixture['key'] in args
if fixture.get('fail_operation') == operation:
    print(os.environ['PRIVATE_SENTINEL'])
    sys.stderr.write(fixture['error']+' '+os.environ['PRIVATE_SENTINEL'])
    sys.exit(fixture.get('exit_code', 23))
print(os.environ['PRIVATE_SENTINEL'], file=sys.stderr)
if operation == 'metadata': print(json.dumps(fixture['metadata']))
elif operation == 'public-key':
    path = next(x.split('=',1)[1] for x in args if x.startswith('--output-file='))
    pathlib.Path(path).write_bytes(pathlib.Path(fixture['public']).read_bytes())
elif operation == 'list':
    created = (root / 'created').exists()
    print(json.dumps([fixture['occurrence']] if not fixture.get('create') or created else []))
else:
    (root / 'created').touch()
    print(os.environ['PRIVATE_SENTINEL'])
''')
        fake.chmod(0o700)

    def invoke(self, **fixture):
        self.fixture.update(fixture)
        (self.root / 'fixture.json').write_text(json.dumps(self.fixture))
        env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH'],
                   TF_PLAN_FILE=str(self.plan), FIXTURE_ROOT=str(self.root), PRIVATE_SENTINEL=self.SECRET,
                   PYTHONWARNINGS='error')
        result = subprocess.run([sys.executable, str(self.scripts / 'notifier-attest.py'), str(self.work)], env=env, text=True, capture_output=True)
        calls = [json.loads(x) for x in (self.root / 'calls.jsonl').read_text().splitlines()] if (self.root / 'calls.jsonl').exists() else []
        self.assertNotIn(self.SECRET, result.stdout + result.stderr)
        self.assertNotIn(str(self.root), result.stdout + result.stderr)
        self.assertNotIn('Warning', result.stdout + result.stderr)
        self.assertNotIn('Traceback', result.stdout + result.stderr)
        return result, calls

    def test_ga_list_verifies_existing_signature_and_declared_beta_signs_only_when_needed(self):
        for create in (False, True):
            with self.subTest(create=create):
                result, calls = self.invoke(create=create, beta_sign_installed=create)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('Exact notifier image attestation verified', result.stdout)
                self.assertTrue(all(call[:5] == ['beta','container','binauthz','attestations','sign-and-create'] for call in calls if call[0] == 'beta'))
                self.assertEqual(sum('sign-and-create' in call for call in calls), int(create))
                (self.root / 'calls.jsonl').unlink()

    def test_native_protojson_byte_encodings_verify_existing_signature_without_resigning(self):
        # Align U+FFFF's UTF-8 bytes to force '+/' (and URL-safe '-_') in the
        # payload deterministically, independent of random signature bytes.
        body = json.loads(base64.b64decode(self.fixture['occurrence']['attestation']['serializedPayload']))
        body['optional'] = {'creator': '\uffff'}
        raw = json.dumps(body, ensure_ascii=False).encode()
        body['optional']['creator'] = 'x' * (-raw.index('\uffff'.encode()) % 3) + '\uffff'
        payload = json.dumps(body, ensure_ascii=False).encode()
        if len(payload) % 3 == 0:
            payload += b'\n'  # Valid signed JSON whitespace; force real padding.
        self.assertIn(b'+/', base64.b64encode(payload))
        self.assertIn(b'-_', base64.urlsafe_b64encode(payload))
        self.assertTrue(base64.b64encode(payload).endswith(b'='))
        signature = subprocess.run(['openssl','dgst','-sha256','-sign',str(self.root/'fixture-private.pem')], input=payload, check=True, capture_output=True).stdout
        for alphabet, unpadded in (('standard',False), ('urlsafe',False), ('standard',True), ('urlsafe',True)):
            with self.subTest(alphabet=alphabet, unpadded=unpadded):
                encode = base64.b64encode if alphabet == 'standard' else base64.urlsafe_b64encode
                def wire(raw):
                    text = encode(raw).decode()
                    return text.rstrip('=') if unpadded else text
                attestation = self.fixture['occurrence']['attestation']
                attestation['serializedPayload'] = wire(payload)
                attestation['signatures'][0]['signature'] = wire(signature)
                result, calls = self.invoke(allow_beta=True, beta_sign_installed=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(any('sign-and-create' in call for call in calls), 'valid native occurrence must not be signed again')
                (self.root/'calls.jsonl').unlink()

    def test_failure_categories_are_fixed_hints_and_preserve_original_exit(self):
        cases = [('component', 'The following components are required to run this command, but are not currently installed: [beta]'),
                 ('permission', 'PERMISSION_DENIED: secret resource policy text'),
                 ('vpcsc', 'PERMISSION_DENIED: Request is prohibited by VPC Service Controls. troubleshootToken=private'),
                 ('network', 'ERROR: Connection reset by peer'),
                 ('unknown', 'unrecognized malformed native failure {private}'),
                 ('unknown', 'PERMISSION_DENIED '+('x' * 65536))]
        for category, error in cases:
            with self.subTest(category=category, size=len(error)):
                result, calls = self.invoke(allow_beta=True, fail_operation='list', error=error, exit_code=23)
                self.assertEqual(result.returncode, 23)
                self.assertIn('operation=attestations-list category='+category+' exit_code=23', result.stderr)
                self.assertNotIn('troubleshootToken', result.stderr)
                self.assertFalse(any('sign-and-create' in call for call in calls))
                (self.root / 'calls.jsonl').unlink()

    def test_classifier_failure_keeps_original_exit_and_unknown_category(self):
        for failure in ('RuntimeError("private")', 'SystemExit(79)'):
            with self.subTest(failure=failure):
                (self.scripts / 'classify-terraform-plan.py').write_text('import sys\nprint("'+self.SECRET+'")\nprint("'+self.SECRET+'", file=sys.stderr)\nraise '+failure)
                result, _ = self.invoke(allow_beta=True, fail_operation='list', error='PERMISSION_DENIED', exit_code=31)
                self.assertEqual(result.returncode, 31)
                self.assertIn('category=unknown exit_code=31', result.stderr)

    def test_each_native_failure_stops_at_that_operation(self):
        expected = {'metadata': 'kms-version-describe', 'public-key': 'kms-public-key',
                    'sign-and-create': 'attestations-sign-and-create'}
        for operation, label in expected.items():
            with self.subTest(operation=operation):
                result, calls = self.invoke(allow_beta=True, create=True, fail_operation=operation, error='PERMISSION_DENIED', exit_code=27)
                self.assertEqual(result.returncode, 27)
                self.assertIn('operation='+label+' category=permission exit_code=27', result.stderr)
                self.assertEqual(calls[-1][4 if calls[-1][0] == 'beta' else 3], operation if operation == 'sign-and-create' else {'metadata':'describe','public-key':'get-public-key'}[operation])
                (self.root / 'calls.jsonl').unlink()

    def test_invalid_key_signature_and_changed_or_stale_plan_proof_refuse(self):
        for field, value in [('algorithm', 'RSA_SIGN_PKCS1_2048_SHA256'), ('protectionLevel','SOFTWARE'), ('state','DISABLED')]:
            with self.subTest(field=field):
                metadata = dict(self.fixture['metadata']); metadata[field] = value
                result, _ = self.invoke(allow_beta=True, metadata=metadata)
                self.assertNotEqual(result.returncode, 0)
                (self.root / 'calls.jsonl').unlink()
                self.fixture['metadata'][field] = {'algorithm':'EC_SIGN_P256_SHA256','protectionLevel':'HSM','state':'ENABLED'}[field]
        self.fixture['occurrence']['attestation']['signatures'][0]['signature'] = base64.b64encode(b'wrong signature').decode()
        result, _ = self.invoke(allow_beta=True)
        self.assertNotEqual(result.returncode, 0)
        for change in ({'plan_sha256': 'wrong'}, {'verified_at': '2000-01-01T00:00:00+00:00'}):
            proof = dict(self.proof); proof.update(change)
            (self.work / 'verified.json').write_text(json.dumps(proof))
            (self.root / 'calls.jsonl').unlink(missing_ok=True)
            result, calls = self.invoke(allow_beta=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(calls, [])


if __name__ == '__main__': unittest.main()
