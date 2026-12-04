"""Exercise snapshot publication against real Git history without GitHub writes."""
import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / '.github/scripts/release-infrastructure.py'
CHECKS = ('repository-checks', 'secret-scan', 'Manifest and workflow validation',
          'Terraform validation (prod)', 'Terraform validation (shared)')


class InfrastructureReleaseTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), 'Missing automatic infrastructure release publisher')
        spec = importlib.util.spec_from_file_location('infrastructure_release', SCRIPT)
        self.release = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.release)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(directory.name)
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'user.name', 'Release Test')
        self.git('config', 'user.email', 'release@example.test')
        self.revision = self.commit('initial source')
        self.checks = [{'id': i + 1, 'name': name, 'app': {'id': 15368},
                        'status': 'completed', 'conclusion': 'success'}
                       for i, name in enumerate(CHECKS)]
        self.releases = []
        self.created = []
        self.main_revision = None
        self.polls = 0
        patch = mock.patch.object(self.release, 'gh', side_effect=self.github)
        patch.start()
        self.addCleanup(patch.stop)
        sleep = mock.patch.object(self.release.time, 'sleep')
        sleep.start()
        self.addCleanup(sleep.stop)

    def git(self, *args):
        return subprocess.check_output(['git', *args], text=True, stderr=subprocess.PIPE).strip()

    def commit(self, message):
        self.git('commit', '-q', '--allow-empty', '-m', message)
        return self.git('rev-parse', 'HEAD')

    def github(self, *args):
        if args == ('api', '/repos/CraftedSignal/infrastructure/git/ref/heads/main'):
            return json.dumps({'object': {'sha': self.main_revision or self.revision}})
        if args[:3] == ('api', '--paginate', '--slurp'):
            path = args[3]
            if '/check-runs?' in path:
                self.assertIn(self.revision, path, 'Checks must describe the exact released commit')
                self.polls += 1
                return json.dumps([{'check_runs': self.checks}])
            if '/releases?' in path:
                return json.dumps([self.releases])
        if args[:2] == ('release', 'create'):
            self.created.append(args)
            return 'https://github.com/CraftedSignal/infrastructure/releases/tag/' + args[2]
        self.fail(f'Unexpected GitHub request: {args}')

    def publish(self):
        self.release.publish(self.revision, attempts=1, interval=0)

    def test_first_release_targets_the_validated_commit_and_has_generated_notes(self):
        self.publish()
        command, = self.created
        self.assertEqual(command[:3], ('release', 'create', 'v0.1.0'))
        self.assertEqual(command[command.index('--target') + 1], self.revision)
        self.assertEqual(command[command.index('--repo') + 1], 'CraftedSignal/infrastructure')
        self.assertIn('--generate-notes', command)
        self.assertIn('--latest', command)
        self.assertNotIn('--notes-start-tag', command)

    def test_patch_increment_uses_numeric_stable_tags_and_ignores_prereleases(self):
        self.git('tag', 'v0.2.9')
        self.commit('second source')
        self.git('tag', '-a', 'v0.2.10', '-m', 'annotated snapshot')
        self.git('tag', 'v9.0.0-rc.1')
        self.git('tag', 'unrelated-tag')
        self.revision = self.commit('third source')
        self.publish()
        command, = self.created
        self.assertEqual(command[2], 'v0.2.11')
        self.assertEqual(command[command.index('--notes-start-tag') + 1], 'v0.2.10')

    def test_rerun_does_not_duplicate_a_published_release(self):
        self.git('tag', 'v0.1.0')
        self.releases = [{'tag_name': 'v0.1.0', 'draft': False, 'prerelease': False}]
        self.publish()
        self.assertEqual(self.created, [])

    def test_interrupted_publication_reuses_the_existing_tag(self):
        self.git('tag', 'v0.1.0')
        self.revision = self.commit('next source')
        self.git('tag', 'v0.1.1')
        self.publish()
        command, = self.created
        self.assertEqual(command[2], 'v0.1.1')
        self.assertIn('--verify-tag', command)
        self.assertEqual(command[command.index('--notes-start-tag') + 1], 'v0.1.0')

    def test_draft_release_is_not_silently_reported_as_published(self):
        self.git('tag', 'v0.1.0')
        self.releases = [{'tag_name': 'v0.1.0', 'draft': True, 'prerelease': False}]
        with self.assertRaisesRegex(ValueError, 'draft|prerelease'):
            self.publish()
        self.assertEqual(self.created, [])

    def test_delayed_ci_run_cannot_replace_a_newer_snapshot(self):
        newer = self.commit('newer source')
        self.git('tag', 'v0.1.0', newer)
        self.git('checkout', '-q', self.revision)
        self.publish()
        self.assertEqual(self.created, [])

    def test_divergent_release_history_fails_closed(self):
        self.git('checkout', '-q', '--orphan', 'unrelated')
        self.commit('unrelated source')
        self.git('tag', 'v0.1.0')
        self.git('checkout', '-q', self.revision)
        with self.assertRaisesRegex(ValueError, 'divergent'):
            self.publish()
        self.assertEqual(self.created, [])

    def test_failed_or_missing_required_checks_prevent_publication(self):
        for conclusion in ('failure', 'cancelled', 'skipped', 'neutral', 'timed_out', None):
            with self.subTest(conclusion=conclusion):
                self.checks[0]['conclusion'] = conclusion
                with self.assertRaises(ValueError):
                    self.publish()
        self.checks = self.checks[1:]
        with self.assertRaisesRegex(ValueError, 'not complete'):
            self.publish()
        self.assertEqual(self.created, [])

    def test_pending_checks_are_polled_before_publishing(self):
        self.checks[0].update(status='in_progress', conclusion=None)
        original = self.github

        def finish_after_first_poll(*args):
            if self.polls:
                self.checks[0].update(status='completed', conclusion='success')
            return original(*args)

        self.release.gh.side_effect = finish_after_first_poll
        self.release.publish(self.revision, attempts=2, interval=0)
        self.assertEqual(self.polls, 2)
        self.assertEqual(len(self.created), 1)

    def test_latest_check_attempt_controls_the_gate(self):
        old = dict(self.checks[0], id=0, conclusion='failure')
        self.checks.append(old)
        self.publish()
        self.assertEqual(len(self.created), 1)
        self.created.clear()
        self.checks.append(dict(old, id=100))
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(self.created, [])

    def test_api_errors_cannot_be_mistaken_for_empty_release_history(self):
        self.release.gh.side_effect = subprocess.CalledProcessError(1, ['gh', 'api'])
        with self.assertRaises(subprocess.CalledProcessError):
            self.publish()
        self.assertEqual(self.created, [])

    def test_a_check_from_another_app_cannot_satisfy_repository_policy(self):
        self.checks[0]['app'] = {'id': 999}
        with self.assertRaisesRegex(ValueError, 'not complete'):
            self.publish()
        self.assertEqual(self.created, [])

    def test_checkout_must_match_the_validated_source_sha(self):
        self.commit('different source')
        with self.assertRaisesRegex(ValueError, 'checkout'):
            self.publish()
        self.assertEqual(self.created, [])

    def test_existing_release_without_a_fetched_tag_requires_review(self):
        self.releases = [{'tag_name': 'v0.1.0', 'draft': False, 'prerelease': False}]
        with self.assertRaisesRegex(ValueError, 'tag.*missing'):
            self.publish()
        self.assertEqual(self.created, [])

    def test_shallow_history_cannot_be_mistaken_for_a_first_release(self):
        clone = tempfile.TemporaryDirectory()
        self.addCleanup(clone.cleanup)
        self.git('clone', '-q', '--depth', '1', Path.cwd().as_uri(), clone.name)
        os.chdir(clone.name)
        with self.assertRaisesRegex(ValueError, 'full Git history'):
            self.publish()
        self.assertEqual(self.created, [])

    def test_cli_rejects_noncanonical_repositories_and_nonpush_events(self):
        env = {'GITHUB_REPOSITORY': 'CraftedSignal/infrastructure',
               'GITHUB_REPOSITORY_ID': '1477651392', 'GITHUB_REPOSITORY_OWNER_ID': '217312886',
               'GITHUB_EVENT_NAME': 'push', 'GITHUB_REF': 'refs/heads/main',
               'GITHUB_SHA': self.revision}
        cases = [('GITHUB_REPOSITORY', 'attacker/infrastructure'),
                 ('GITHUB_REPOSITORY_ID', '1'), ('GITHUB_REPOSITORY_OWNER_ID', '1'),
                 ('GITHUB_REF', 'refs/heads/feature'), ('GITHUB_EVENT_NAME', 'pull_request'),
                 ('GITHUB_EVENT_NAME', 'workflow_dispatch')]
        for key, value in cases:
            with self.subTest(key=key, value=value), mock.patch.dict(os.environ, {**env, key: value}):
                with self.assertRaisesRegex(SystemExit, 'canonical main push'):
                    self.release.main()
        self.assertEqual(self.created, [])

    def test_main_advancing_before_publication_skips_the_superseded_source(self):
        newer = self.commit('later main source with workflow changes')
        self.git('checkout', '-q', self.revision)
        original = self.github

        def advance_after_release_lookup(*args):
            if len(args) > 3 and '/releases?' in args[3]:
                self.main_revision = newer
            return original(*args)

        self.release.gh.side_effect = advance_after_release_lookup
        self.publish()
        self.assertEqual(self.created, [])

    def test_superseded_commit_skips_before_polling_cancelled_checks(self):
        self.checks[0]['conclusion'] = 'cancelled'
        self.main_revision = self.commit('later main source')
        self.git('checkout', '-q', self.revision)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.publish()
        self.assertIn('Skipped:', output.getvalue())
        self.assertEqual(self.polls, 0)
        self.assertEqual(self.created, [])

    def test_cancelled_check_after_main_advances_skips_publication(self):
        self.checks[0]['conclusion'] = 'cancelled'
        newer = self.commit('later main source')
        self.git('checkout', '-q', self.revision)
        original = self.github

        def advance_during_poll(*args):
            if len(args) > 3 and '/check-runs?' in args[3]:
                self.main_revision = newer
            return original(*args)

        self.release.gh.side_effect = advance_during_poll
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.publish()
        self.assertIn('Skipped:', output.getvalue())
        self.assertEqual(self.created, [])


if __name__ == '__main__':
    unittest.main()
