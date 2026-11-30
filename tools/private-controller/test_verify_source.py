import importlib.util
import contextlib
import io
import pathlib
import unittest
from unittest.mock import patch
import subprocess

MODULE = pathlib.Path(__file__).with_name('verify_source.py')
spec = importlib.util.spec_from_file_location('verify_source', MODULE)
verify_source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_source)

SHA = 'a' * 40


def successful_checks():
    return [dict(name=name, head_sha=SHA, status='completed', conclusion='success',
                 app={'id': 15368}, started_at='2026-01-01T00:00:00Z', id=i)
            for i, name in enumerate(verify_source.REQUIRED_CHECKS, 1)]


def api_for(checks=None, heads=(SHA, SHA), repo=None):
    heads = iter(heads)
    repo = repo or {'id': 1477651392, 'owner': {'id': 217312886},
                    'full_name': 'CraftedSignal/infrastructure', 'default_branch': 'main', 'visibility': 'public'}
    def api(path):
        if path == 'repos/CraftedSignal/infrastructure':
            return repo
        if path.endswith('/branches/main'):
            return {'commit': {'sha': next(heads)}}
        if '/check-runs?' in path:
            return [{'check_runs': successful_checks() if checks is None else checks}]
        raise AssertionError(path)
    return api


class VerifySourceTest(unittest.TestCase):
    def test_accepts_exact_current_main_with_successful_github_actions_checks(self):
        self.assertEqual(verify_source.verify(SHA, api_for()), SHA)

    def test_rejects_invalid_or_non_main_commit(self):
        for bad in ('main', 'A' * 40, 'a' * 39):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verify_source.verify(bad, api_for())
        with self.assertRaises(ValueError):
            verify_source.verify(SHA, api_for(heads=('b' * 40,)))

    def test_rejects_wrong_repository_identity(self):
        valid = {'id': 1477651392, 'owner': {'id': 217312886},
                 'full_name': 'CraftedSignal/infrastructure', 'default_branch': 'main', 'visibility': 'public'}
        for change in ({'id': 42}, {'owner': {'id': 42}}, {'full_name': 'attacker/infrastructure'},
                       {'default_branch': 'other'}, {'visibility': 'private'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify_source.verify(SHA, api_for(repo={**valid, **change}))

    def test_rejects_absent_untrusted_or_failed_check(self):
        checks = successful_checks()
        for replacement in (None, dict(checks[0], app={'id': 1}),
                            dict(checks[0], conclusion='failure'),
                            dict(checks[0], status='in_progress'),
                            dict(checks[0], head_sha='b' * 40)):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                verify_source.verify(SHA, api_for(checks=checks[1:] + ([] if replacement is None else [replacement])))

    def test_rejects_newer_failed_rerun_even_if_old_run_passed(self):
        checks = successful_checks()
        checks.append(dict(checks[0], id=99, started_at='2026-01-02T00:00:00Z', conclusion='failure'))
        with self.assertRaises(ValueError):
            verify_source.verify(SHA, api_for(checks=checks))

    def test_rejects_main_advancing_during_verification(self):
        with self.assertRaises(ValueError):
            verify_source.verify(SHA, api_for(heads=(SHA, 'b' * 40)))

    def test_rejects_private_source_in_public_mode(self):
        repo = {'id': 1477651392, 'owner': {'id': 217312886},
                'full_name': 'CraftedSignal/infrastructure', 'default_branch': 'main', 'visibility': 'private'}
        with self.assertRaises(ValueError):
            verify_source.verify(SHA, api_for(repo=repo))

    def test_rejects_queued_new_run_without_started_at(self):
        checks = successful_checks()
        checks.append(dict(checks[0], id=99, started_at=None, status='queued', conclusion=None))
        with self.assertRaises(ValueError):
            verify_source.verify(SHA, api_for(checks=checks))

    def test_api_transport_failure_cannot_succeed(self):
        def broken(_):
            raise subprocess.CalledProcessError(1, ['gh', 'api'])
        with self.assertRaises(subprocess.CalledProcessError):
            verify_source.verify(SHA, broken)

    def test_cli_returns_failure_when_api_fails(self):
        with patch.object(verify_source.sys, 'argv', ['verify_source.py', SHA]), \
             patch.object(verify_source, 'gh_api', side_effect=subprocess.CalledProcessError(1, ['gh', 'api'])), \
             contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(verify_source.main(), 1)

    def test_checks_all_api_pages(self):
        checks = successful_checks()
        base = api_for()
        def paged(path):
            if '/check-runs?' in path:
                return [{'check_runs': checks[:2]}, {'check_runs': checks[2:]}]
            return base(path)
        self.assertEqual(verify_source.verify(SHA, paged), SHA)


if __name__ == '__main__':
    unittest.main()
