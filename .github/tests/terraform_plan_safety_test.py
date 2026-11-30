import json
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/check-production-plan.py'
WORKFLOW = Path(__file__).resolve().parents[1] / 'workflows/deploy-infra.yml'


class ProductionPlanSafetyTest(unittest.TestCase):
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
        self.assertIn('terraform apply -auto-approve -input=false "$TF_PLAN_FILE"', production_job)


if __name__ == '__main__':
    unittest.main()
