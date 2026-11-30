#!/usr/bin/env python3
"""Archive bounded scanner reports in private storage without printing them."""
import argparse
import base64
import re
import subprocess
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

import transfer_reports

BUCKET = 'craftedsignal-runtime-security-reports-671785339580'


def access_token():
    try:
        result = subprocess.run(['gcloud', 'auth', 'print-access-token', '--quiet'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=True)
        token = result.stdout.decode('ascii').strip()
        if not re.fullmatch(r'[A-Za-z0-9._~-]{1,16384}', token):
            raise ValueError('invalid token')
        return token
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError):
        raise ValueError('private report archive failed') from None


def archive(directory, run_id, attempt):
    if not re.fullmatch(r'[1-9][0-9]{0,19}', run_id) or not re.fullmatch(r'[1-9][0-9]{0,9}', attempt):
        raise ValueError('invalid run identity')
    try:
        payload = base64.b64decode(transfer_reports.pack(directory), validate=True)
        token = access_token()
        query = urllib.parse.urlencode({'uploadType': 'media', 'name': 'runs/' + run_id + '-' + attempt + '.json.gz',
                                        'ifGenerationMatch': '0'})
        request = urllib.request.Request('https://storage.googleapis.com/upload/storage/v1/b/' + BUCKET + '/o?' + query,
            data=payload, headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/gzip'}, method='POST')
        with urllib.request.urlopen(request, timeout=60) as response:
            if response.status != 200:
                raise ValueError('unexpected response')
    except (OSError, ValueError, KeyError, UnicodeError):
        raise ValueError('private report archive failed') from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--attempt', required=True)
    args = parser.parse_args()
    try:
        archive(args.directory, args.run_id, args.attempt)
    except Exception:
        # Unexpected provider errors must not publish response bodies or credentials.
        raise SystemExit('Private report archival failed.') from None
    print('Private report archived.')


if __name__ == '__main__':
    main()
