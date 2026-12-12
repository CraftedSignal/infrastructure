import base64
import copy
import importlib.util
import json
from pathlib import Path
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
if __name__ == '__main__': unittest.main()
