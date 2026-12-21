import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/check-production-plan.py'
WORKFLOW = Path(__file__).resolve().parents[1] / 'workflows/deploy-infra.yml'


class ProductionPlanSafetyTest(unittest.TestCase):
    def test_approval_file_is_private_and_cannot_be_overwritten(self):
        plan = {'resource_changes': [self.resource_change('resource.example', ['update'])]}
        with tempfile.TemporaryDirectory() as directory:
            approval = Path(directory) / 'approval'
            command = [sys.executable, str(SCRIPT), '--write-approval', str(approval)]
            result = subprocess.run(command, input=json.dumps(plan), capture_output=True, text=True)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(0o600, approval.stat().st_mode & 0o777)
            self.assertRegex(approval.read_text(), r'^[0-9a-f]{40}:[0-9]{10}:[0-9a-f]{64}$')
            self.assertNotIn(approval.read_text(), result.stdout + result.stderr)
            self.assertNotEqual(0, subprocess.run(command, input=json.dumps(plan), capture_output=True, text=True).returncode)

    def test_both_apply_jobs_require_safety_without_private_approval_fingerprints(self):
        workflow = WORKFLOW.read_text()
        shared = workflow.split('  terraform:\n', 1)[1].split('  terraform-prod:\n', 1)[0]
        prod = workflow.split('  terraform-prod:', 1)[1].split('\n  drift:', 1)[0]
        for job, scope in ((shared, 'shared'), (prod, 'production')):
            with self.subTest(scope=scope):
                self.assertFalse('--require-approval' in job, 'Apply still requires a private approval')
                self.assertFalse('APPROVED_' in job, 'Apply still requires an approval fingerprint')
                self.assertFalse('public-runner-approval.py' in job, 'Apply still waits for human approval')
                self.assertIn(f"steps.{scope}_plan_safety.outcome == 'success'", job)
                self.assertLess(job.index(f'id: {scope}_plan_safety'), job.index('- name: Terraform Apply'))
                apply_scope = 'shared' if scope == 'shared' else 'prod'
                self.assertIn(f'bash "$GITHUB_WORKSPACE/.github/scripts/apply-terraform-plan.sh" {apply_scope}', job)

    def test_apply_requires_an_exact_privately_approved_plan(self):
        plan = {'format_version': '1.2', 'timestamp': 'first', 'resource_changes': [
            {'address': 'resource.example', 'mode': 'managed', 'change': {
                'actions': ['update'], 'before': {'value': 'old'}, 'after': {'value': 'new'}}}]}
        canonical = {key: value for key, value in plan.items() if key != 'timestamp'}
        digest = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
        commit = '1' * 40
        def check(candidate, approval):
            env = dict(os.environ, APPROVED_TERRAFORM_PLAN_SHA256=approval, GITHUB_SHA=commit)
            return subprocess.run([sys.executable, str(SCRIPT), '--require-approval'], input=json.dumps(candidate),
                                  capture_output=True, text=True, env=env, check=False)
        approval = f'{commit}:{int(time.time()) + 1800}:{digest}'
        self.assertEqual(0, check(dict(plan, timestamp='second'), approval).returncode)
        self.assertNotEqual(0, check(plan, '').returncode)
        self.assertNotEqual(0, check(plan, f'{commit}:{int(time.time()) - 1}:{digest}').returncode)
        self.assertNotEqual(0, check(plan, f'{"2" * 40}:{int(time.time()) + 1800}:{digest}').returncode)
        changed = json.loads(json.dumps(plan))
        changed['resource_changes'][0]['change']['after']['value'] = 'unexpected-secret-value'
        result = check(changed, approval)
        self.assertNotEqual(0, result.returncode)
        self.assertNotIn('unexpected-secret-value', result.stdout + result.stderr)
        self.assertNotIn(digest, result.stdout + result.stderr)

    def test_dependency_order_does_not_change_approval_but_content_does(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('plan_safety', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        plan = {'resource_changes': [self.resource_change('example', ['update'])],
                'relevant_attributes': [
                    {'resource': 'a', 'attribute': ['settings', 0, 'id']},
                    {'resource': 'b', 'attribute': ['name']},
                ]}
        reordered = json.loads(json.dumps(plan))
        reordered['relevant_attributes'].reverse()
        self.assertEqual(module.plan_digest(plan), module.plan_digest(reordered))
        reordered['relevant_attributes'][0]['attribute'] = ['different']
        self.assertNotEqual(module.plan_digest(plan), module.plan_digest(reordered))
        reordered = json.loads(json.dumps(plan))
        reordered['relevant_attributes'][0]['attribute'].reverse()
        self.assertNotEqual(module.plan_digest(plan), module.plan_digest(reordered))

    def test_firestore_database_etag_does_not_invalidate_review(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('plan_safety', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        resource = {'address': 'module.feed.google_firestore_database.default',
                    'type': 'google_firestore_database', 'mode': 'managed',
                    'change': {'actions': ['no-op'], 'before': {'etag': 'one', 'earliest_version_time': 'first', 'location_id': 'europe'},
                               'after': {'etag': 'one', 'earliest_version_time': 'first', 'location_id': 'europe'}}}
        plan = {'resource_changes': [resource],
                'planned_values': {'root_module': {'resources': [{'type': 'google_firestore_database', 'address': resource['address'],
                                                                  'values': {'etag': 'one', 'earliest_version_time': 'first', 'location_id': 'europe'}}]}}}
        newer = json.loads(json.dumps(plan))
        newer['resource_changes'][0]['change']['before']['etag'] = 'two'
        newer['resource_changes'][0]['change']['before']['earliest_version_time'] = 'second'
        newer['resource_changes'][0]['change']['after']['earliest_version_time'] = 'second'
        newer['planned_values']['root_module']['resources'][0]['values']['earliest_version_time'] = 'second'
        newer['resource_changes'][0]['change']['after']['etag'] = 'two'
        newer['planned_values']['root_module']['resources'][0]['values']['etag'] = 'two'
        self.assertEqual(module.plan_digest(plan), module.plan_digest(newer))
        newer['resource_changes'][0]['change']['after']['location_id'] = 'other'
        self.assertNotEqual(module.plan_digest(plan), module.plan_digest(newer))
        other = {'resource_changes': [{'address': 'other', 'type': 'other', 'mode': 'managed',
                                       'change': {'actions': ['no-op'], 'after': {'etag': 'one'}}}]}
        changed = json.loads(json.dumps(other))
        changed['resource_changes'][0]['change']['after']['etag'] = 'two'
        self.assertNotEqual(module.plan_digest(other), module.plan_digest(changed))
        planned_update = json.loads(json.dumps(plan))
        planned_update['resource_changes'][0]['change']['actions'] = ['update']
        changed_update = json.loads(json.dumps(planned_update))
        changed_update['resource_changes'][0]['change']['after']['etag'] = 'two'
        self.assertNotEqual(module.plan_digest(planned_update), module.plan_digest(changed_update))
        changed_update = json.loads(json.dumps(planned_update))
        changed_update['resource_changes'][0]['change']['after']['earliest_version_time'] = 'second'
        self.assertNotEqual(module.plan_digest(planned_update), module.plan_digest(changed_update))

    def run_plan(self, plan):
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=json.dumps(plan),
            capture_output=True,
            text=True,
            check=False,
        )

    def resource_change(self, address, actions, mode='managed'):
        return {'address': address, 'mode': mode, 'change': {'actions': actions}}

    def test_blocks_gke_cluster_deletion(self):
        address = 'module.platform.module.gke.google_container_cluster.autopilot'
        result = self.run_plan({'resource_changes': [self.resource_change(address, ['delete'])]})

        self.assertEqual(1, result.returncode)
        self.assertNotIn(address, result.stdout + result.stderr)
        self.assertIn('cannot delete, forget, or replace', result.stdout)

    def test_blocks_replacements_in_both_action_orders(self):
        for actions in (['delete', 'create'], ['create', 'delete']):
            with self.subTest(actions=actions):
                result = self.run_plan({
                    'resource_changes': [self.resource_change('google_sql_database_instance.production', actions)]
                })
                self.assertEqual(1, result.returncode)
                self.assertNotIn('google_sql_database_instance.production', result.stdout + result.stderr)

    def test_blocks_forgetting_a_managed_resource(self):
        result = self.run_plan({
            'resource_changes': [self.resource_change('google_container_cluster.production', ['forget'])]
        })

        self.assertEqual(1, result.returncode)
        self.assertIn('forget', result.stdout)

    def test_allows_non_destructive_managed_and_data_source_actions(self):
        result = self.run_plan({'resource_changes': [
            self.resource_change('google_compute_network.production', ['update']),
            self.resource_change('google_sql_database_instance.production', ['no-op']),
            self.resource_change('google_secret_manager_secret.new', ['create']),
            self.resource_change('data.google_project.current', ['read'], mode='data'),
            self.resource_change('data.google_project.retired', ['delete'], mode='data'),
        ]})

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('safety check passed', result.stdout)

    def test_fails_closed_on_malformed_plan_json(self):
        for plan in ('SYNTHETIC_SECRET_not_json', '{"planned_values": {}}'):
            with self.subTest(plan=plan):
                result = subprocess.run(
                    [sys.executable, str(SCRIPT)],
                    input=plan,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(2, result.returncode)
                self.assertNotIn('SYNTHETIC_SECRET', result.stdout + result.stderr)
                self.assertIn('Unable to verify production Terraform plan safely', result.stderr)

    def test_fails_closed_on_malformed_resource_changes(self):
        invalid_changes = [
            [None],
            [{'address': 'resource.example', 'mode': 'managed', 'change': {'actions': []}}],
            [{'address': 'resource.example', 'mode': 'unknown', 'change': {'actions': ['delete']}}],
        ]
        for changes in invalid_changes:
            with self.subTest(changes=changes):
                result = self.run_plan({'resource_changes': changes})
                self.assertEqual(2, result.returncode)
                self.assertIn('Unable to verify production Terraform plan safely', result.stderr)

    def test_fails_closed_on_unknown_actions_without_printing_values(self):
        for actions in (['SYNTHETIC_SECRET_unknown'], ['create', 'update'], ['no-op', 'delete']):
            with self.subTest(actions=actions):
                result = self.run_plan({'resource_changes': [self.resource_change('sensitive.address', actions)]})
                self.assertEqual(2, result.returncode)
                self.assertNotIn('SYNTHETIC_SECRET', result.stdout + result.stderr)
                self.assertNotIn('sensitive.address', result.stdout + result.stderr)

    def test_shared_apply_checks_the_saved_plan_and_cleans_up_its_json(self):
        workflow = WORKFLOW.read_text()
        shared = workflow.split('  terraform:\n', 1)[1].split('  terraform-prod:\n', 1)[0]
        self.assertIn('id: shared_plan_safety', shared)
        self.assertIn('terraform show -json "$TF_PLAN_FILE" > "$TF_PLAN_JSON_FILE"', shared)
        self.assertIn('check-production-plan.py" --scope shared < "$TF_PLAN_JSON_FILE"', shared)
        self.assertIn("steps.shared_plan_safety.outcome == 'success'", shared)
        self.assertLess(shared.index('id: shared_plan_safety'), shared.index('- name: Terraform Apply'))
        self.assertIn('"$TF_PLAN_JSON_FILE"', shared.split('- name: Remove confidential runner-local files', 1)[1])

    def test_shared_scope_blocks_replacement_without_leaking_the_resource(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), '--scope', 'shared'],
            input=json.dumps({'resource_changes': [self.resource_change('SYNTHETIC_SECRET_shared', ['create', 'delete'])]}),
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, result.returncode)
        self.assertIn('Shared plan safety check failed', result.stdout)
        self.assertNotIn('SYNTHETIC_SECRET_shared', result.stdout + result.stderr)

    def test_production_apply_is_gated_on_the_exact_saved_plan(self):
        workflow = WORKFLOW.read_text()
        production_job = workflow.split('  terraform-prod:', 1)[1].split('\n  drift:', 1)[0]
        plan_show = 'terraform show -json "$TF_PLAN_FILE" > "$TF_PLAN_JSON_FILE" 2> "$TF_PLAN_SHOW_LOG"'
        checker = 'python3 "$GITHUB_WORKSPACE/.github/scripts/check-production-plan.py" < "$TF_PLAN_JSON_FILE"'

        self.assertIn(plan_show, production_job)
        self.assertIn(checker, production_job)
        self.assertIn("steps.production_plan_safety.outcome == 'success'", production_job)
        self.assertLess(production_job.index(plan_show), production_job.index(checker))
        self.assertLess(production_job.index(checker), production_job.index('- name: Terraform Apply'))
        self.assertIn('bash "$GITHUB_WORKSPACE/.github/scripts/apply-terraform-plan.sh" prod', production_job)


if __name__ == '__main__':
    unittest.main()
