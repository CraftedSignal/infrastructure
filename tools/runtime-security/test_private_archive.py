import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import private_archive


class PrivateArchiveTest(unittest.TestCase):
    def test_archives_bounded_reports_to_fixed_bucket_with_create_precondition(self):
        with tempfile.TemporaryDirectory() as root:
            reports = Path(root)
            (reports / 'summary.json').write_text(json.dumps({'passed': False}))
            (reports / 'inventory.json').write_text(json.dumps({'images': ['sensitive']}))
            with mock.patch.object(private_archive, 'access_token', return_value='SECRET'), \
                 mock.patch.object(private_archive.urllib.request, 'urlopen') as send:
                send.return_value.__enter__.return_value.status = 200
                private_archive.archive(reports, '123', '2')
                request = send.call_args.args[0]
                self.assertIn('ifGenerationMatch=0', request.full_url)
                self.assertIn('123-2', request.full_url)
                self.assertIn(private_archive.BUCKET, request.full_url)
                self.assertEqual('Bearer SECRET', request.get_header('Authorization'))
                self.assertNotIn(b'sensitive', request.data)

    def test_rejects_invalid_run_identity_before_network(self):
        for run, attempt in [('x', '1'), ('1/2', '1'), ('1', '0'), ('1', 'a')]:
            with self.subTest(run=run, attempt=attempt), mock.patch.object(private_archive, 'access_token') as token:
                with self.assertRaises(ValueError):
                    private_archive.archive(Path('/unused'), run, attempt)
                token.assert_not_called()

    def test_network_failure_never_reports_response_or_credentials(self):
        with tempfile.TemporaryDirectory() as root:
            reports = Path(root)
            (reports / 'summary.json').write_text('{}')
            (reports / 'inventory.json').write_text('{}')
            with mock.patch.object(private_archive, 'access_token', return_value='SECRET'), \
                 mock.patch.object(private_archive.urllib.request, 'urlopen', side_effect=OSError('private-response')):
                with self.assertRaisesRegex(ValueError, '^private report archive failed$'):
                    private_archive.archive(reports, '123', '1')
