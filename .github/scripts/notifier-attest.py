#!/usr/bin/env python3
"""After saved-plan gates: verify/create the exact existing v2 KMS attestation."""
import base64
import binascii
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import datetime

RELEASE = json.loads((Path(__file__).resolve().parents[1] / 'releases/notifier-8e5ce59.json').read_text())
PROJECT = 'craftedsignal-prod'
NOTE = 'projects/craftedsignal-prod/notes/craftedsignal-prod-attestor-note'
KEY = 'projects/craftedsignal-prod/locations/europe-west1/keyRings/craftedsignal-prod/cryptoKeys/binauthz-attestor-key/cryptoKeyVersions/2'
KEY_ID = '//cloudkms.googleapis.com/v1/' + KEY
IMAGE = RELEASE['image'] + '@' + RELEASE['digest']
KEY_FLAGS = ['--project=' + PROJECT, '--location=europe-west1', '--keyring=craftedsignal-prod', '--key=binauthz-attestor-key']
NATIVE_OPERATIONS = frozenset({'kms-version-describe', 'kms-public-key', 'attestations-list', 'attestations-sign-and-create'})
MAX_NATIVE_ERROR_BYTES = 64 * 1024
COMPONENT_ERROR = re.compile(r'\bthe following components are required\b|\bthis action requires the installation of components\b|\bcomponent manager is disabled\b', re.IGNORECASE)
NETWORK_ERROR = re.compile(r'\bconnection (?:reset|refused|aborted)\b|\bname resolution\b|\bmax retries exceeded\b|\bunable to connect\b|\bsslerror\b|\bcertificate_verify_failed\b', re.IGNORECASE)
PROTOJSON_BYTES = re.compile(r'(?:[A-Za-z0-9+/]+|[A-Za-z0-9_-]+)={0,2}')


def require(condition):
    if not condition: raise ValueError('attestation verification failed')


def native_error_category(path, offset):
    """Return a fixed hint only, never any native diagnostic or identifier."""
    try:
        with path.open('rb') as source:
            source.seek(offset)
            raw = source.read(MAX_NATIVE_ERROR_BYTES + 1)
        if len(raw) > MAX_NATIVE_ERROR_BYTES:
            return 'unknown'
        text = raw.decode('utf-8', errors='replace')
        # Reuse reviewed generic permission/perimeter/timeout patterns. A
        # classifier failure (including accidental output) stays private.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            hints = runpy.run_path(str(Path(__file__).with_name('classify-terraform-plan.py')))['categories'](text)
        if 'service_perimeter' in hints: return 'vpcsc'
        if COMPONENT_ERROR.search(text): return 'component'
        if 'permission_denied' in hints: return 'permission'
        if 'timeout' in hints or NETWORK_ERROR.search(text): return 'network'
    except (Exception, SystemExit):
        pass
    return 'unknown'


def shell_exit_code(code):
    if code < 0: return min(255, 128 - code)
    return code if 0 < code <= 255 else 1


def decode_protojson_bytes(value):
    # ProtoJSON bytes accept standard or URL-safe base64, padded or unpadded.
    # Validate alphabet, padding and pad bits; never discard malformed input.
    require(isinstance(value, str) and PROTOJSON_BYTES.fullmatch(value))
    data = value.rstrip('=')
    padding = len(value) - len(data)
    needed = -len(data) % 4
    require(needed != 3 and (padding == 0 or padding == needed))
    standard = data.replace('-', '+').replace('_', '/')
    decoded = base64.b64decode(standard + '=' * needed, validate=True)
    require(base64.b64encode(decoded).decode().rstrip('=') == standard)
    return decoded


def candidates(occurrences):
    require(isinstance(occurrences, list))
    result = []
    for occurrence in occurrences:
        try:
            if occurrence['noteName'] != NOTE or occurrence['resourceUri'] != IMAGE or occurrence['kind'] != 'ATTESTATION': continue
            attestation = occurrence['attestation']
            body = decode_protojson_bytes(attestation['serializedPayload'])
            critical = json.loads(body)['critical']
            if critical != {'identity': {'docker-reference': RELEASE['image']}, 'image': {'docker-manifest-digest': RELEASE['digest']}, 'type': 'Google cloud binauthz container signature'}: continue
            for signature in attestation['signatures']:
                if signature['publicKeyId'] == KEY_ID:
                    result.append((body, decode_protojson_bytes(signature['signature'])))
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
    error_path = work / 'attestation.log'
    with error_path.open('ab') as log:
        def cloud(operation, args):
            require(operation in NATIVE_OPERATIONS)
            offset = log.tell()
            try:
                return subprocess.check_output(['gcloud'] + args + ['--quiet'], stderr=log)
            except subprocess.CalledProcessError as error:
                log.flush()
                category = native_error_category(error_path, offset)
                print('::error::Notifier existing-identity operation failed: operation=' + operation + ' category=' + category + ' exit_code=' + str(shell_exit_code(error.returncode)) + '. Diagnostic hint only; no authority fallback.', file=sys.stderr)
                raise
        metadata = json.loads(cloud('kms-version-describe', ['kms', 'keys', 'versions', 'describe', '2'] + KEY_FLAGS + ['--format=json']))
        require(metadata['name'] == KEY and metadata['state'] == 'ENABLED' and metadata['protectionLevel'] == 'HSM' and metadata['algorithm'] == 'EC_SIGN_P256_SHA256')
        key_file = work / 'attestor-public.pem'
        cloud('kms-public-key', ['kms', 'keys', 'versions', 'get-public-key', '2'] + KEY_FLAGS + ['--output-file=' + str(key_file)])
        def verified():
            values = json.loads(cloud('attestations-list', ['container', 'binauthz', 'attestations', 'list', '--project=' + PROJECT,
                                      '--artifact-url=' + IMAGE, '--filter=noteName=' + NOTE, '--format=json']))
            for body, signature in candidates(values):
                (work / 'attestation-payload').write_bytes(body)
                (work / 'attestation-signature').write_bytes(signature)
                if subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(key_file), '-signature', str(work / 'attestation-signature'), str(work / 'attestation-payload')], stdout=log, stderr=log, check=False).returncode == 0:
                    return True
            return False
        if not verified():
            cloud('attestations-sign-and-create', ['beta', 'container', 'binauthz', 'attestations', 'sign-and-create', '--project=' + PROJECT,
                   '--artifact-url=' + IMAGE, '--note=' + NOTE, '--keyversion=' + KEY])
            require(verified())
    print('Exact notifier image attestation verified against the existing HSM v2 key.')

if __name__ == '__main__':
    try: main()
    except subprocess.CalledProcessError as error:
        print('Notifier existing-key attestation failed; private diagnostics retained runner-local. Existing workflow identity only; no fallback or permission change.', file=sys.stderr)
        sys.exit(shell_exit_code(error.returncode))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('Notifier existing-key attestation failed; inspect private diagnostics for the denied operation. Existing workflow identity only; no fallback or permission change.', file=sys.stderr)
        sys.exit(1)
