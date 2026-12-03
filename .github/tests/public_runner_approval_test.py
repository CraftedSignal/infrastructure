import importlib.util
import contextlib
import io
import pathlib
import tempfile
import unittest
from unittest import mock

PATH = pathlib.Path(__file__).resolve().parents[1] / 'scripts/public-runner-approval.py'

def load():
    spec = importlib.util.spec_from_file_location('approval', PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class RunnerApprovalTest(unittest.TestCase):
    def setUp(self):
        self.mod = load()
        self.env = {'id': 42, 'name': 'terraform-review-shared', 'protection_rules': [
            {'type': 'required_reviewers', 'prevent_self_review': True,
             'reviewers': [{'type': 'User', 'reviewer': {'id': 77}}]}]}
        self.review = {'state': 'approved', 'comment': 'approve-plan ' + 'a' * 32,
                       'user': {'id': 77}, 'environments': [{'id': 42, 'name': 'terraform-review-shared'}]}

    def test_only_matching_independent_explicit_approval_counts(self):
        a = self.mod.approved
        self.assertTrue(a(self.env, [self.review], 'shared', 'a' * 32, 99))
        for update in ({'state': 'rejected'}, {'comment': 'approved'}, {'comment': 'approve-plan ' + 'b' * 32},
                       {'user': {'id': 99}}, {'user': {'id': 88}}, {'environments': [{'id': 43}]}):
            self.assertFalse(a(self.env, [{**self.review, **update}], 'shared', 'a' * 32, 99))
        self.assertFalse(a({**self.env, 'protection_rules': []}, [self.review], 'shared', 'a' * 32, 99))
        rule = {**self.env['protection_rules'][0], 'prevent_self_review': False}
        self.assertFalse(a({**self.env, 'protection_rules': [rule]}, [self.review], 'shared', 'a' * 32, 99))
        self.assertFalse(a(self.env, [self.review], 'prod', 'a' * 32, 99))

    def test_snapshot_is_private_and_detects_changed_plan(self):
        with tempfile.TemporaryDirectory() as d:
            plan = pathlib.Path(d) / 'plan'
            record = pathlib.Path(d) / 'review'
            plan.write_bytes(b'confidential-value')
            with mock.patch.object(self.mod.secrets, 'token_hex', return_value='a' * 32):
                self.mod.start(plan, record, 'shared', 100)
            self.assertEqual(record.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(b'confidential-value', record.read_bytes())
            self.assertTrue(self.mod.intact(plan, record, 'shared', 101))
            self.assertFalse(self.mod.intact(plan, record, 'prod', 101))
            self.assertFalse(self.mod.intact(plan, record, 'shared', 1901))
            plan.write_bytes(b'changed')
            self.assertFalse(self.mod.intact(plan, record, 'shared', 101))

    def test_end_to_end_gate_verifies_challenge_and_rejects_rerun(self):
        import os
        import sys
        with tempfile.TemporaryDirectory() as d:
            plan = pathlib.Path(d) / 'plan'
            summary = pathlib.Path(d) / 'summary'
            plan.write_bytes(b'confidential-value')
            env = {'GITHUB_REPOSITORY_ID': '1477651392', 'GITHUB_REPOSITORY': 'CraftedSignal/infrastructure',
                   'GITHUB_REF': 'refs/heads/main', 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_RUN_ID': '42',
                   'GITHUB_ACTOR_ID': '99', 'TF_PLAN_FILE': str(plan), 'RUNNER_TEMP': d,
                   'GITHUB_STEP_SUMMARY': str(summary), 'GH_TOKEN': 'fake'}
            with mock.patch.dict(os.environ, env), mock.patch.object(self.mod.secrets, 'token_hex', return_value='a' * 32):
                live_log = io.StringIO()
                with mock.patch.object(sys, 'argv', ['script', 'start', 'shared']), contextlib.redirect_stdout(live_log):
                    self.mod.main()
                self.assertIn('approve-plan ' + 'a' * 32, live_log.getvalue())
                self.assertNotIn('confidential-value', live_log.getvalue())
                self.assertIn('approve-plan ' + 'a' * 32, summary.read_text())
                self.assertNotIn('confidential-value', summary.read_text())
                with mock.patch.object(self.mod, 'fetch', side_effect=[self.env, [self.review]]):
                    with mock.patch.object(sys, 'argv', ['script', 'wait', 'shared']):
                        self.mod.main()
                with mock.patch.object(sys, 'argv', ['script', 'verify', 'shared']):
                    self.mod.main()
                plan.write_bytes(b'changed after approval')
                with mock.patch.object(sys, 'argv', ['script', 'verify', 'shared']):
                    with self.assertRaises(ValueError):
                        self.mod.main()
                env['GITHUB_RUN_ATTEMPT'] = '2'
                with mock.patch.dict(os.environ, env), mock.patch.object(sys, 'argv', ['script', 'wait', 'shared']):
                    with self.assertRaises(ValueError):
                        self.mod.main()


class ConsumedReviewTest(unittest.TestCase):
    def setUp(self):
        self.mod = load()

    def test_consumed_approval_is_rejected_without_waiting(self):
        mod = load()
        env = {'id': 42, 'name': 'terraform-review-shared'}
        wrong = {'state': 'approved', 'comment': 'wrong', 'environments': [{'id': 42, 'name': 'terraform-review-shared'}]}
        self.assertTrue(mod.review_consumed(env, [wrong]))
        self.assertFalse(mod.review_consumed(env, [{'environments': [{'id': 43, 'name': 'terraform-review-prod'}]}]))
        self.assertFalse(mod.review_consumed(env, []))

    def test_bad_review_or_unprotected_environment_fails_immediately(self):
        import os
        import sys
        for envobj, reviews in [
            ({'id': 42, 'name': 'terraform-review-shared', 'protection_rules': []}, []),
            ({'id': 42, 'name': 'terraform-review-shared', 'protection_rules': [
                {'type': 'required_reviewers', 'prevent_self_review': True,
                 'reviewers': [{'type': 'User', 'reviewer': {'id': 77}}]}]},
             [{'state': 'approved', 'comment': 'wrong', 'environments': [{'id': 42, 'name': 'terraform-review-shared'}]}])]:
            with tempfile.TemporaryDirectory() as d:
                plan = pathlib.Path(d) / 'plan'
                plan.write_bytes(b'value')
                self.mod.start(plan, pathlib.Path(d) / 'terraform-review-shared.json', 'shared', 100)
                context = {'GITHUB_REPOSITORY_ID': '1477651392', 'GITHUB_REPOSITORY': 'CraftedSignal/infrastructure',
                           'GITHUB_REF': 'refs/heads/main', 'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_RUN_ID': '42',
                           'GITHUB_ACTOR_ID': '99', 'TF_PLAN_FILE': str(plan), 'RUNNER_TEMP': d, 'GH_TOKEN': 'fake'}
                with mock.patch.dict(os.environ, context), mock.patch.object(sys, 'argv', ['script', 'wait', 'shared']), \
                     mock.patch.object(self.mod.time, 'time', return_value=101), \
                     mock.patch.object(self.mod, 'fetch', side_effect=[envobj, reviews]), \
                     mock.patch.object(self.mod.time, 'sleep') as sleep:
                    with self.assertRaises(ValueError):
                        self.mod.main()
                    sleep.assert_not_called()


if __name__ == '__main__':
    unittest.main()
