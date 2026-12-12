#!/usr/bin/env python3
"""After plan approval only: verify/create the exact existing v2 KMS attestation."""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import datetime

RELEASE = json.loads((Path(__file__).resolve().parents[1] / 'releases/notifier-f568144.json').read_text())
PROJECT = 'craftedsignal-prod'
NOTE = 'projects/craftedsignal-prod/notes/craftedsignal-prod-attestor-note'
KEY = 'projects/craftedsignal-prod/locations/europe-west1/keyRings/craftedsignal-prod/cryptoKeys/binauthz-attestor-key/cryptoKeyVersions/2'
KEY_ID = '//cloudkms.googleapis.com/v1/' + KEY
IMAGE = RELEASE['image'] + '@' + RELEASE['digest']
KEY_FLAGS = ['--project=' + PROJECT, '--location=europe-west1', '--keyring=craftedsignal-prod', '--key=binauthz-attestor-key']


def require(condition):
    if not condition: raise ValueError('attestation verification failed')


def candidates(occurrences):
    require(isinstance(occurrences, list))
    result = []
    for occurrence in occurrences:
        try:
            if occurrence['noteName'] != NOTE or occurrence['resourceUri'] != IMAGE or occurrence['kind'] != 'ATTESTATION': continue
            attestation = occurrence['attestation']
            body = base64.b64decode(attestation['serializedPayload'], validate=True)
            critical = json.loads(body)['critical']
            if critical != {'identity': {'docker-reference': RELEASE['image']}, 'image': {'docker-manifest-digest': RELEASE['digest']}, 'type': 'Google cloud binauthz container signature'}: continue
            for signature in attestation['signatures']:
                if signature['publicKeyId'] == KEY_ID:
                    result.append((body, base64.b64decode(signature['signature'], validate=True)))
        except (ValueError, KeyError, TypeError, binascii.Error): continue
    return result


def main():
    require(len(sys.argv) == 2)
    work = Path(sys.argv[1])
    os.umask(0o077)
    proof = json.loads((work / 'verified.json').read_text())
    require(proof['digest'] == RELEASE['digest'] and proof['binary'] == RELEASE['binary_sha256'])
    age = (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(proof['verified_at'])).total_seconds()
    require(0 <= age < 3600)
    require(proof['plan_sha256'] == hashlib.sha256(Path(os.environ['TF_PLAN_FILE']).read_bytes()).hexdigest())
    with (work / 'attestation.log').open('ab') as log:
        def cloud(args):
            try:
                return subprocess.check_output(['gcloud'] + args + ['--quiet'], stderr=log)
            except subprocess.SubprocessError:
                # Operation names are fixed public literals, never diagnostics,
                # credentials, payloads, private report contents or policy data.
                print('::error::Notifier existing-identity operation failed: gcloud ' + ' '.join(args[:5]) + '. Inspect private diagnostics; no authority fallback.', file=sys.stderr)
                raise
        metadata = json.loads(cloud(['kms', 'keys', 'versions', 'describe', '2'] + KEY_FLAGS + ['--format=json']))
        require(metadata['name'] == KEY and metadata['state'] == 'ENABLED' and metadata['protectionLevel'] == 'HSM' and metadata['algorithm'] == 'EC_SIGN_P256_SHA256')
        key_file = work / 'attestor-public.pem'
        cloud(['kms', 'keys', 'versions', 'get-public-key', '2'] + KEY_FLAGS + ['--output-file=' + str(key_file)])
        def verified():
            values = json.loads(cloud(['beta', 'container', 'binauthz', 'attestations', 'list', '--project=' + PROJECT,
                                      '--artifact-url=' + IMAGE, '--filter=noteName=' + NOTE, '--format=json']))
            for body, signature in candidates(values):
                (work / 'attestation-payload').write_bytes(body)
                (work / 'attestation-signature').write_bytes(signature)
                if subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(key_file), '-signature', str(work / 'attestation-signature'), str(work / 'attestation-payload')], stdout=log, stderr=log, check=False).returncode == 0:
                    return True
            return False
        if not verified():
            cloud(['beta', 'container', 'binauthz', 'attestations', 'sign-and-create', '--project=' + PROJECT,
                   '--artifact-url=' + IMAGE, '--note=' + NOTE, '--keyversion=' + KEY])
            require(verified())
    print('Exact notifier image attestation verified against the existing HSM v2 key.')

if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('Notifier existing-key attestation failed; inspect private diagnostics for the denied operation. Existing workflow identity only; no fallback or permission change.', file=sys.stderr)
        sys.exit(1)
