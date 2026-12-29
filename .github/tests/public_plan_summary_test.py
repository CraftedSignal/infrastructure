import json
import pathlib
import shutil
import tempfile
import subprocess
import sys
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'scripts/public-plan-summary.py'
SECRET = 'SYNTHETIC_Secret_Exploit_123'


def run(plan):
    plan = {'format_version':'1.2', 'complete':True, 'errored':False, **plan}
    return subprocess.run([sys.executable, str(SCRIPT)], input=json.dumps(plan), text=True, capture_output=True)


def resource(kind, actions, mode='managed'):
    return {'type': kind, 'mode': mode, 'address': SECRET, 'index': SECRET,
            'change': {'actions': actions, 'before': {'sensitive': SECRET},
                       'after': {'sensitive': SECRET}, 'before_sensitive': {},
                       'after_sensitive': {}}, 'provider_name': SECRET}


class PublicPlanSummaryTest(unittest.TestCase):
    def test_summary_has_only_fixed_categories_and_counts(self):
        plan = {'resource_changes': [resource('google_storage_bucket',['create']),
                                     resource('google_storage_bucket',['update']),
                                     resource('google_iam_workload_identity_pool',['delete','create']),
                                     resource('google_secret_manager_secret',['read'], 'data'),
                                     resource('custom_' + SECRET,['update']),
                                     resource('google_storage_bucket',['no-op'])],
                'output_changes': {SECRET: {'actions':['update'], 'after': SECRET}}, 'variables': {SECRET: SECRET}}
        result = run(plan)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        self.assertIn('| google_storage_bucket | 1 | 1 | 0 | 0 | 0 |', result.stdout)
        self.assertIn('| google_iam_workload_identity_pool | 1 | 0 | 1 | 0 | 1 |', result.stdout)
        self.assertIn('| Other resources | 0 | 1 | 0 | 0 | 0 |', result.stdout)
        self.assertIn('values and identifiers are omitted', result.stdout)
        self.assertIn('| Outputs | 0 | 1 | 0 | 0 | 0 |', result.stdout)

    def test_unrecognized_type_and_injected_values_never_appear(self):
        for kind in (SECRET, 'google_storage_bucket' + SECRET, 'google_storage_bucket\n' + SECRET):
            with self.subTest(kind=kind):
                result = run({'resource_changes': [resource(kind,['update'])]})
                self.assertEqual(result.returncode, 0)
                self.assertNotIn(SECRET, result.stdout + result.stderr)
                self.assertIn('| Other resources |',result.stdout)

    def test_never_echoes_arbitrary_plan_fields_identifiers_values_or_hashes(self):
        token = SECRET
        digest = 'a' * 64
        ignored = {token: [token, digest, {token: token}]}
        change = resource('google_storage_bucket', ['update'])
        change.update({'address': token, 'index': token, 'provider_name': token,
                       'module_address': token, 'name': token, 'extra': ignored})
        change['change'].update({'before': ignored, 'after': ignored,
                                 'before_sensitive': ignored, 'after_sensitive': ignored,
                                 'after_unknown': ignored, 'replace_paths': [token]})
        plan = {'resource_changes':[change], 'resource_drift':[change],
                'output_changes':{token:{'actions':['update'], 'before':ignored,
                                         'after':ignored, 'after_unknown':ignored}},
                'variables':ignored, 'planned_values':ignored, 'prior_state':ignored,
                'configuration':ignored, 'relevant_attributes':[ignored],
                'checks':[ignored], 'timestamp':token, token:token}
        result=run(plan)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertNotIn(token,result.stdout+result.stderr)
        self.assertNotIn(digest,result.stdout+result.stderr)
        self.assertIn('| google_storage_bucket | 0 | 1 | 0 | 0 | 0 |', result.stdout)

    def test_only_exact_allowlisted_types_are_displayed(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('public_plan_summary', SCRIPT)
        module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        known=sorted(module.TYPE_CATEGORY)
        records=[resource(kind,['create']) for kind in known]
        records += [resource('google_storage_bucket' + SECRET,['create']),resource(SECRET,['create'])]
        result=run({'resource_changes':records})
        self.assertEqual(result.returncode,0,result.stderr)
        labels=[line.split('|')[1].strip() for line in result.stdout.splitlines()
                if line.startswith('| ') and not line.startswith('| ---')]
        self.assertEqual(set(labels),set(known)|{'Resource type','Other resources'})
        self.assertNotIn(SECRET,result.stdout+result.stderr)
        self.assertIn('| Other resources | 2 | 0 | 0 | 0 | 0 |',result.stdout)

    def test_output_changes_and_resource_replacements_are_counted(self):
        outputs={str(i):{'actions':[action], 'after':SECRET} for i,action in enumerate(('create','update','delete','read','no-op'))}
        outputs[SECRET]={'actions':['delete','create'], 'before':SECRET, 'after':SECRET}
        plan={'resource_changes':[resource('google_storage_bucket',['create','delete'])],
              'output_changes':outputs}
        result=run(plan)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('| google_storage_bucket | 1 | 0 | 1 | 0 | 1 |',result.stdout)
        self.assertIn('| Outputs | 2 | 1 | 2 | 1 | 1 |',result.stdout)
        self.assertNotIn(SECRET,result.stdout+result.stderr)

    def test_observed_drift_separate_from_changes(self):
        result = run({'resource_changes': [resource('google_storage_bucket',['no-op'])],
                      'resource_drift': [resource('google_storage_bucket',['update'])]})
        self.assertEqual(result.returncode, 0)
        self.assertIn('Observed drift',result.stdout)
        self.assertNotIn(SECRET,result.stdout + result.stderr)

    def test_state_only_forget_is_separate_from_delete_and_never_exposes_values(self):
        result = run({'resource_changes': [
            resource('google_project_iam_custom_role', ['forget']),
            resource('google_project_iam_member', ['forget']),
            resource('google_project_iam_member', ['delete']),
            resource(SECRET, ['forget'])]})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('| Resource type | Create | Update | Delete | Read | Replace | Forget |', result.stdout)
        self.assertIn('| google_project_iam_custom_role | 0 | 0 | 0 | 0 | 0 | 1 |', result.stdout)
        self.assertIn('| google_project_iam_member | 0 | 0 | 1 | 0 | 0 | 1 |', result.stdout)
        self.assertIn('| Other resources | 0 | 0 | 0 | 0 | 0 | 1 |', result.stdout)
        self.assertIn('Forget counts remove state ownership without deleting cloud resources.', result.stdout)
        self.assertIn('does not approve an apply', result.stdout)
        self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_forget_must_be_a_single_resource_action(self):
        for plan in (
                {'resource_changes': [resource('google_project_iam_member', ['forget', 'create'])]},
                {'resource_changes': [resource('google_project_iam_member', ['update', 'forget'])]},
                {'output_changes': {SECRET: {'actions': ['forget'], 'before': SECRET}}}):
            with self.subTest(plan=plan):
                result = run(plan)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertNotIn(SECRET, result.stderr)

    def test_malformed_or_unsupported_plans_fail_without_partial_output(self):
        for plan in ({'resource_changes':None}, {'resource_changes':[{}]},
                     {'resource_changes':[resource('google_storage_bucket',[SECRET])]},
                     {'resource_changes':[resource('google_storage_bucket',['update'],'invalid')]},
                     {'resource_changes':[], 'format_version':'2.0'},
                     {'resource_changes':[], 'complete':False},
                     {'resource_changes':[], 'errored':True},
                     {'resource_changes':[], 'output_changes':None},
                     {'resource_changes':[], 'output_changes':{SECRET:{'actions':[SECRET]}}}):
            with self.subTest(plan=plan):
                result=run(plan)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn(SECRET,result.stdout + result.stderr)
                self.assertEqual(result.stdout,'')

    @unittest.skipUnless(shutil.which('terraform'), 'terraform is required for this regression')
    def test_real_empty_terraform_plan_omits_resource_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = pathlib.Path(temp)
            (folder/'main.tf').write_text('terraform {\n  required_version = ">= 1.15.0"\n}\n')
            for command in (['terraform','init','-backend=false','-input=false'],
                            ['terraform','plan','-input=false','-out=out.tfplan']):
                subprocess.run(command,cwd=folder,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            raw=subprocess.check_output(['terraform','show','-json','out.tfplan'],cwd=folder,stderr=subprocess.DEVNULL)
            plan=json.loads(raw)
            self.assertNotIn('resource_changes',plan)
            result=run(plan)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('No planned resource changes', result.stdout)

    @unittest.skipUnless(shutil.which('terraform'), 'terraform is required for this regression')
    def test_real_four_resource_state_handoff_is_summarized(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = pathlib.Path(temp)
            config = folder / 'main.tf'
            config.write_text('resource "terraform_data" "handoff" {\n count = 4\n input = "' + SECRET + '"\n}\n')
            for command in (['terraform', 'init', '-backend=false', '-input=false'],
                            ['terraform', 'apply', '-auto-approve', '-input=false']):
                subprocess.run(command, cwd=folder, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=True)
            config.write_text('removed {\n from = terraform_data.handoff\n lifecycle { destroy = false }\n}\n')
            subprocess.run(['terraform', 'plan', '-input=false', '-out=out.tfplan'], cwd=folder,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            plan = json.loads(subprocess.check_output(['terraform', 'show', '-json', 'out.tfplan'],
                                                     cwd=folder, stderr=subprocess.DEVNULL))
            self.assertEqual([entry['change']['actions'] for entry in plan['resource_changes']],
                             [['forget']] * 4)
            result = run(plan)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('| Other resources | 0 | 0 | 0 | 0 | 0 | 4 |', result.stdout)
            self.assertNotIn(SECRET, result.stdout + result.stderr)

    def test_public_workflow_keeps_plan_in_local_files(self):
        workflow = (SCRIPT.parents[1] / 'workflows/deploy-infra.yml').read_text()
        for scope in ('shared','production'):
            with self.subTest(scope=scope):
                fragment = workflow.split('      - name: Publish safe ' + scope + ' plan overview\n', 1)[1].split('      - name:', 1)[0]
                self.assertIn("steps.plan.outcome == 'success' && github.event.repository.private == false", fragment)
                self.assertIn('terraform show -json "$TF_PLAN_FILE" > "$TF_PLAN_JSON_FILE" 2> "$TF_PLAN_SHOW_LOG"', fragment)
                self.assertIn('public-plan-summary.py" < "$TF_PLAN_JSON_FILE" | tee -a "$GITHUB_STEP_SUMMARY"', fragment)
                self.assertEqual(fragment.count('tee '), 1)

    def test_empty_plan_shows_no_changes(self):
        result=run({'resource_changes':[]})
        self.assertEqual(result.returncode,0)
        self.assertIn('No planned resource changes', result.stdout)

if __name__ == '__main__': unittest.main()
