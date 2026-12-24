import importlib.util
import contextlib
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch, Mock

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/repository-security.py'


class RepositorySecurityTest(unittest.TestCase):
    def load(self):
        self.assertTrue(SCRIPT.is_file(), 'Missing auditable GitHub settings controller')
        spec = importlib.util.spec_from_file_location('repository_security', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_controller_targets_only_the_new_immutable_repository_identity(self):
        module = self.load()
        for name in ('CraftedSignal/infrastructure-rebuild-20261130', 'CraftedSignal/infrastructure'):
            with self.subTest(name=name):
                metadata = {'id': 1477651392, 'full_name': name, 'owner': {'id': 217312886}}
                self.assertEqual(name, module.trusted_repository_name(metadata))
        for metadata in (
                {'id': 1155322151, 'full_name': 'CraftedSignal/infrastructure', 'owner': {'id': 217312886}},
                {'id': 1477651392, 'full_name': 'Other/infrastructure', 'owner': {'id': 217312886}},
                {'id': 1477651392, 'full_name': 'CraftedSignal/infrastructure', 'owner': {'id': 1}},
                {'id': '1477651392', 'full_name': 'CraftedSignal/infrastructure', 'owner': {'id': 217312886}},
                {}):
            with self.subTest(metadata=metadata), self.assertRaises(RuntimeError):
                module.trusted_repository_name(metadata)

    def test_api_never_writes_before_resolving_trusted_identity(self):
        module = self.load()
        resolved = 'CraftedSignal/infrastructure-rebuild-20261130'
        with patch.object(module, 'resolve_repository', return_value=resolved), \
                patch.object(module.subprocess, 'run', return_value=Mock(returncode=0, stdout='{}')) as run:
            module.gh_api('/actions/permissions', 'PUT', {'enabled': False})
            self.assertIn('repositories/1477651392/actions/permissions', run.call_args.args[0])
        with patch.object(module, 'resolve_repository', side_effect=RuntimeError('identity mismatch')), \
                patch.object(module.subprocess, 'run') as run:
            with self.assertRaises(RuntimeError):
                module.gh_api('/actions/permissions', 'PUT', {'enabled': False})
            run.assert_not_called()

    def publication_fixture(self, overrides=None):
        responses = {
            '': {'private': True, 'id': 123},
            '/actions/workflows?per_page=100': self.workflow_inventory(),
            '/actions/runs?per_page=1': {'total_count': 0, 'workflow_runs': []},
            '/actions/artifacts?per_page=1': {'total_count': 0, 'artifacts': []},
            '/actions/secrets?per_page=100': {'total_count': 0, 'secrets': []},
            '/dependabot/secrets?per_page=100': {'total_count': 0, 'secrets': []},
            '/environments?per_page=100': {'total_count': 0, 'environments': []},
            'orgs/CraftedSignal/actions/secrets?per_page=100': {'total_count': 0, 'secrets': []},
            'orgs/CraftedSignal/dependabot/secrets?per_page=100': {'total_count': 0, 'secrets': []},
        }
        responses.update(overrides or {})
        calls = []

        def api(endpoint, method='GET', data=None):
            calls.append((endpoint, method))
            result = responses[endpoint]
            if isinstance(result, Exception):
                raise result
            return result

        return api, calls

    def workflow_inventory(self, state='disabled_manually'):
        paths = ['deploy-app', 'deploy-infra', 'deploy-threat-bot', 'claude-security-review']
        return {'total_count': len(paths), 'workflows': [
            {'path': '.github/workflows/' + name + '.yml', 'state': state} for name in paths]}

    def test_publication_freeze_requires_current_definitions_and_exact_disabled_states(self):
        endpoint = '/actions/workflows?per_page=100'
        for state in ['disabled_manually', 'disabled_inactivity', 'disabled_fork']:
            with self.subTest(state=state):
                api, calls = self.publication_fixture({endpoint: self.workflow_inventory(state)})
                self.assertTrue(self.load().publication_github_audit(api)['ok'])
                self.assertTrue(all(method == 'GET' for _, method in calls))
        for index in range(4):
            with self.subTest(enabled=index):
                inventory = self.workflow_inventory()
                inventory['workflows'][index]['state'] = 'active'
                api, _ = self.publication_fixture({endpoint: inventory})
                self.assertFalse(self.load().publication_github_audit(api)['ok'])

    def test_publication_freeze_also_checks_legacy_and_unrecognized_workflows(self):
        endpoint = '/actions/workflows?per_page=100'
        for name in ['deploy-ti-bot', 'claude-code-review', 'new-credentialed-workflow', 'repository-checks']:
            for state in ['active', 'disabled_manually']:
                with self.subTest(name=name, state=state):
                    inventory = self.workflow_inventory()
                    inventory['workflows'].append({'path': '.github/workflows/' + name + '.yml', 'state': state})
                    inventory['total_count'] += 1
                    api, _ = self.publication_fixture({endpoint: inventory})
                    self.assertEqual(state == 'disabled_manually', self.load().publication_github_audit(api)['ok'])
        # A frozen legacy definition cannot substitute for the current renamed file.
        inventory = self.workflow_inventory()
        inventory['workflows'][-1]['path'] = '.github/workflows/claude-code-review.yml'
        api, _ = self.publication_fixture({endpoint: inventory})
        self.assertFalse(self.load().publication_github_audit(api)['ok'])

    def test_github_generated_dependabot_workflows_do_not_masquerade_as_frozen(self):
        inventory = self.workflow_inventory()
        for name in ['dynamic/dependabot/dependabot-updates', 'dynamic/dependabot/update-graph']:
            inventory['workflows'].append({'path': name, 'state': 'active'})
        inventory['total_count'] = len(inventory['workflows'])
        api, calls = self.publication_fixture({'/actions/workflows?per_page=100': inventory})
        report = self.load().publication_github_audit(api)
        self.assertTrue(report['ok'])
        self.assertIn('can start', report['scope'])
        self.assertGreaterEqual(calls.count(('/actions/runs?per_page=1', 'GET')), 2)
        for rogue in ['dynamic/dependabot/custom', 'dynamic/not-dependabot/update-graph']:
            bad = self.workflow_inventory()
            bad['workflows'].append({'path': rogue, 'state': 'active'})
            bad['total_count'] += 1
            api, _ = self.publication_fixture({'/actions/workflows?per_page=100': bad})
            self.assertFalse(self.load().publication_github_audit(api)['ok'])

    def test_publication_rechecks_runs_after_secret_grants(self):
        base, _ = self.publication_fixture()
        reads = []
        def api(endpoint, method='GET', data=None):
            if endpoint == '/actions/runs?per_page=1':
                reads.append(1)
                return {'total_count': 0 if len(reads) == 1 else 1}
            return base(endpoint, method, data)
        report = self.load().publication_github_audit(api)
        self.assertFalse(report['ok'])
        self.assertEqual(2, len(reads))

    def test_post_publication_audit_requires_public_and_is_read_only(self):
        module = self.load()
        api, calls = self.publication_fixture({'': {'private': False, 'id': 123}})
        report = module.publication_github_audit(api, expected_private=False)
        self.assertTrue(report['ok'])
        self.assertFalse(report['private'])
        self.assertGreaterEqual(calls.count(('', 'GET')), 2)
        self.assertTrue(all(method == 'GET' for _, method in calls))
        private_api, _ = self.publication_fixture()
        self.assertFalse(module.publication_github_audit(private_api, expected_private=False)['ok'])
        self.assertFalse(module.publication_github_audit(api)['ok'])

    def test_publication_audits_recheck_visibility_and_fail_closed(self):
        module = self.load()
        for expected_private in (True, False):
            for final in (not expected_private, None, 'error'):
                with self.subTest(expected_private=expected_private, final=final):
                    base, _ = self.publication_fixture({'': {'private': expected_private, 'id': 123}})
                    reads = []
                    def api(endpoint, method='GET', data=None):
                        if endpoint == '':
                            reads.append(1)
                            if len(reads) > 1:
                                if final == 'error':
                                    raise RuntimeError('visibility unavailable')
                                return {'private': final, 'id': 123}
                        return base(endpoint, method, data)
                    self.assertFalse(module.publication_github_audit(api, expected_private=expected_private)['ok'])
                    self.assertEqual(2, len(reads))

    def test_post_publication_audit_rejects_malformed_credentials_and_live_workflows(self):
        module = self.load()
        for endpoint, value in [
                ('/actions/secrets?per_page=100', {'total_count': 1}),
                ('/actions/artifacts?per_page=1', {'total_count': 1}),
                ('/actions/runs?per_page=1', {'total_count': 1}),
                ('/actions/workflows?per_page=100', self.workflow_inventory('active')),
                ('orgs/CraftedSignal/actions/secrets?per_page=100', RuntimeError('unavailable'))]:
            with self.subTest(endpoint=endpoint):
                api, calls = self.publication_fixture({'': {'private': False, 'id': 123}, endpoint: value})
                self.assertFalse(module.publication_github_audit(api, expected_private=False)['ok'])
                self.assertTrue(all(method == 'GET' for _, method in calls))

    def test_publication_allows_inventoried_secrets_when_workflows_are_frozen_and_runs_drained(self):
        api, calls = self.publication_fixture({
            '/actions/secrets?per_page=100': {'total_count': 1, 'secrets': [{'name': 'CLOUDFLARE_API_TOKEN'}]},
            'orgs/CraftedSignal/actions/secrets?per_page=100': {
                'total_count': 1, 'secrets': [{'name': 'EXISTING_ORG_SECRET', 'visibility': 'selected'}]},
            'orgs/CraftedSignal/actions/secrets/EXISTING_ORG_SECRET/repositories?per_page=100': {
                'total_count': 1, 'repositories': [{'id': 123}]},
        })
        report = self.load().publication_github_audit(api)
        self.assertTrue(report['ok'])
        self.assertIn('credentials', report['scope'].lower())
        self.assertNotIn('CLOUDFLARE_API_TOKEN', json.dumps(report))
        self.assertTrue(all(method == 'GET' for _, method in calls))

    def test_post_publication_cli_never_discloses_api_errors(self):
        module = self.load()
        api, _ = self.publication_fixture({
            '': {'private': False, 'id': 123},
            'orgs/CraftedSignal/actions/secrets?per_page=100': RuntimeError('SENSITIVE_VALUE'),
        })
        out = io.StringIO()
        with patch.object(module, 'gh_api', side_effect=api), \
                patch.object(module.sys, 'argv', ['repository-security.py', 'post-publication-github-audit']), \
                contextlib.redirect_stdout(out):
            self.assertEqual(1, module.main())
        self.assertNotIn('SENSITIVE_VALUE', out.getvalue())
        self.assertFalse(json.loads(out.getvalue())['ok'])

    def test_publication_audit_does_not_echo_malformed_visibility(self):
        api, _ = self.publication_fixture({'': {'private': 'SENSITIVE_VALUE', 'id': 123}})
        report = self.load().publication_github_audit(api, expected_private=False)
        self.assertFalse(report['ok'])
        self.assertNotIn('SENSITIVE_VALUE', json.dumps(report))

    def test_run_count_must_be_an_actual_integer_zero(self):
        for count in [False, None, '0', -1]:
            api, _ = self.publication_fixture({'/actions/runs?per_page=1': {'total_count': count}})
            self.assertFalse(self.load().publication_github_audit(api)['ok'])

    def test_explicit_exception_allows_only_the_identified_queued_run_with_no_jobs(self):
        run = {'id': 46638290725, 'status': 'queued', 'event': 'workflow_dispatch',
               'head_sha': '3e2d2fe143587f107ab26f092bf5eca30c8e272a'}
        endpoint = '/actions/runs?per_page=1'
        jobs = '/actions/runs/46638290725/jobs?per_page=1'
        base = {endpoint: {'total_count': 1, 'workflow_runs': [run]},
                jobs: {'total_count': 0, 'jobs': []}}
        module = self.load()
        api, _ = self.publication_fixture(base)
        self.assertFalse(module.publication_github_audit(api)['ok'])
        api, _ = self.publication_fixture(base)
        report = module.publication_github_audit(api, allow_known_stuck_run=True)
        self.assertTrue(report['ok'])
        self.assertIn('may start', report['accepted_risks'][0])
        for field, value in [('id', 123), ('status', 'in_progress'), ('event', 'push'),
                             ('head_sha', 'other')]:
            with self.subTest(field=field):
                api, _ = self.publication_fixture({**base, endpoint: {'total_count': 1, 'workflow_runs': [{**run, field: value}]}})
                self.assertFalse(module.publication_github_audit(api, allow_known_stuck_run=True)['ok'])
        for malformed in ({'total_count': 1, 'jobs': [{'id': 1}]}, {'total_count': 0, 'jobs': [None]}, {'total_count': False, 'jobs': []}):
            with self.subTest(jobs=malformed):
                api, _ = self.publication_fixture({**base, jobs: malformed})
                self.assertFalse(module.publication_github_audit(api, allow_known_stuck_run=True)['ok'])
        api, _ = self.publication_fixture({**base, endpoint: {'total_count': 2, 'workflow_runs': [run]}})
        self.assertFalse(module.publication_github_audit(api, allow_known_stuck_run=True)['ok'])

    def test_artifact_and_credential_counts_fail_closed_on_malformed_values(self):
        module = self.load()
        for expected_private in (True, False):
            for endpoint in ('/actions/artifacts?per_page=1', '/actions/secrets?per_page=100', '/dependabot/secrets?per_page=100'):
                for count in (False, None, '0', -1):
                    with self.subTest(expected_private=expected_private, endpoint=endpoint, count=count):
                        api, _ = self.publication_fixture({'': {'private': expected_private, 'id': 123}, endpoint: {'total_count': count}})
                        self.assertFalse(module.publication_github_audit(api, expected_private=expected_private)['ok'])
            for count in (False, None, '0', -1):
                with self.subTest(expected_private=expected_private, environment_count=count):
                    api, _ = self.publication_fixture({'': {'private': expected_private, 'id': 123}, '/environments?per_page=100': {'total_count': count, 'environments': []}})
                    self.assertFalse(module.publication_github_audit(api, expected_private=expected_private)['ok'])
                with self.subTest(expected_private=expected_private, environment_secret_count=count):
                    api, _ = self.publication_fixture({
                        '': {'private': expected_private, 'id': 123},
                        '/environments?per_page=100': {'total_count': 1, 'environments': [{'name': 'prod'}]},
                        '/environments/prod/secrets?per_page=100': {'total_count': count},
                    })
                    self.assertFalse(module.publication_github_audit(api, expected_private=expected_private)['ok'])

    def test_publication_zero_counts_require_matching_empty_result_lists(self):
        module = self.load()
        for expected_private in (True, False):
            for endpoint, field in (
                ('/actions/runs?per_page=1', 'workflow_runs'),
                ('/actions/artifacts?per_page=1', 'artifacts'),
                ('/actions/secrets?per_page=100', 'secrets'),
                ('/dependabot/secrets?per_page=100', 'secrets'),
                ('/environments/prod/secrets?per_page=100', 'secrets'),
            ):
                for bad_value in (None, {}, [None], [{'id': 42}]):
                    with self.subTest(expected_private=expected_private, endpoint=endpoint, value=bad_value):
                        overrides = {'': {'private': expected_private, 'id': 123},
                                     endpoint: {'total_count': 0, field: bad_value}}
                        if endpoint.startswith('/environments/'):
                            overrides['/environments?per_page=100'] = {'total_count': 1, 'environments': [{'name': 'prod'}]}
                        api, _ = self.publication_fixture(overrides)
                        self.assertFalse(module.publication_github_audit(api, expected_private=expected_private)['ok'])
                with self.subTest(expected_private=expected_private, endpoint=endpoint, value='missing'):
                    overrides = {'': {'private': expected_private, 'id': 123}, endpoint: {'total_count': 0}}
                    if endpoint.startswith('/environments/'):
                        overrides['/environments?per_page=100'] = {'total_count': 1, 'environments': [{'name': 'prod'}]}
                    api, _ = self.publication_fixture(overrides)
                    self.assertFalse(module.publication_github_audit(api, expected_private=expected_private)['ok'])

    def test_publication_freeze_rejects_missing_truncated_duplicate_or_malformed_inventory(self):
        endpoint = '/actions/workflows?per_page=100'
        scenarios = [{'total_count': 0, 'workflows': []}]
        count = self.workflow_inventory()['total_count']
        for total in [0, count - 1, count + 1, -1, True, str(count)]:
            scenarios.append(dict(self.workflow_inventory(), total_count=total))
        for state in ['disabled_unknown', 'deleted', '', None, 7]:
            inventory = self.workflow_inventory()
            inventory['workflows'][-1]['state'] = state
            scenarios.append(inventory)
        for field in ['path', 'state']:
            inventory = self.workflow_inventory()
            del inventory['workflows'][-1][field]
            scenarios.append(inventory)
        inventory = self.workflow_inventory()
        inventory['workflows'][-1]['path'] = inventory['workflows'][0]['path']
        scenarios.append(inventory)
        scenarios.extend([{'total_count': 4, 'workflows': None}, {'total_count': 4, 'workflows': {}}])
        for inventory in scenarios:
            with self.subTest(inventory=inventory):
                api, _ = self.publication_fixture({endpoint: inventory})
                report = self.load().publication_github_audit(api)
                outcome = next(item for item in report['checks'] if item['control'] == 'privileged-workflows-frozen')
                self.assertFalse(outcome['ok'])
                self.assertFalse(report['ok'])

    def test_public_controls_refuse_private_repository_before_any_write(self):
        module = self.load()
        calls = []

        def api(endpoint, method='GET', data=None):
            calls.append((endpoint, method, data))
            return {'private': True, 'default_branch': 'main'}

        with self.assertRaisesRegex(RuntimeError, 'private'):
            module.apply_public_controls(api, module.load_policy())
        self.assertTrue(all(method == 'GET' for _, method, _ in calls))

    def test_staged_public_controls_refuse_private_and_changed_head_before_writes(self):
        module = self.load()
        for private, heads in [(True, ['current']), (False, ['current', 'changed'])]:
            calls = []
            def api(endpoint, method='GET', data=None):
                calls.append((endpoint, method, data))
                if endpoint == '':
                    return {'private': private, 'default_branch': 'main'}
                if endpoint == '/commits/main':
                    return {'sha': heads.pop(0)}
                if endpoint == '/rulesets?per_page=100':
                    return []
                raise AssertionError(endpoint)
            with self.assertRaises(RuntimeError):
                module.apply_staged_public_controls(api, module.load_policy())
            self.assertTrue(all(method == 'GET' for _, method, _ in calls))

    def test_staged_public_controls_install_reviewed_rules_without_waiting_for_checks(self):
        module = self.load()
        policy = module.load_policy()
        calls = []
        def api(endpoint, method='GET', data=None):
            calls.append((endpoint, method, data))
            if endpoint == '' and method == 'GET':
                return {'private': False, 'default_branch': 'main'}
            if endpoint == '/commits/main':
                return {'sha': 'current'}
            if endpoint == '/rulesets?per_page=100':
                return []
            return {}
        module.apply_staged_public_controls(api, policy)
        writes = [(endpoint, method, data) for endpoint, method, data in calls if method != 'GET']
        self.assertEqual(('/rulesets', 'POST', policy['public_ruleset']), writes[0])
        self.assertTrue(any(endpoint == '/private-vulnerability-reporting' for endpoint, _, _ in writes))
        self.assertFalse(any('check-runs' in endpoint for endpoint, _, _ in calls))
        self.assertTrue(all('visibility' not in (data or {}) and 'private' not in (data or {})
                            for _, _, data in writes))

    def test_staged_public_controls_reject_duplicate_rulesets_before_writes(self):
        module = self.load()
        policy = module.load_policy()
        calls = []
        def api(endpoint, method='GET', data=None):
            calls.append((endpoint, method, data))
            if endpoint == '':
                return {'private': False, 'default_branch': 'main'}
            if endpoint == '/commits/main':
                return {'sha': 'current'}
            if endpoint == '/rulesets?per_page=100':
                rule = {'name': policy['public_ruleset']['name'], 'source_type': 'Repository',
                        'source': module.REPOSITORY, 'id': 1}
                return [rule, dict(rule, id=2)]
            raise AssertionError(endpoint)
        with self.assertRaisesRegex(RuntimeError, 'Multiple managed rulesets'):
            module.apply_staged_public_controls(api, policy)
        self.assertTrue(all(method == 'GET' for _, method, _ in calls))

    def test_public_controls_require_success_on_current_main_from_github_actions(self):
        module = self.load()
        for head_sha, app_id, conclusion in [('old', 15368, 'success'), ('current', 42, 'success'), ('current', 15368, 'failure')]:
            calls = []

            def api(endpoint, method='GET', data=None):
                calls.append((endpoint, method, data))
                if endpoint == '':
                    return {'private': False, 'default_branch': 'main'}
                if endpoint == '/commits/main':
                    return {'sha': 'current'}
                return {'check_runs': [{'name': 'repository-checks', 'head_sha': head_sha,
                                        'app': {'id': app_id}, 'status': 'completed', 'conclusion': conclusion}]}

            with self.assertRaisesRegex(RuntimeError, 'required GitHub Actions check'):
                module.apply_public_controls(api, module.load_policy())
            self.assertTrue(all(method == 'GET' for _, method, _ in calls))

    def test_baseline_never_changes_visibility_or_purchases_security_features(self):
        module = self.load()
        writes = []

        def api(endpoint, method='GET', data=None):
            if method != 'GET':
                writes.append((endpoint, data))
            return {'private': True} if endpoint == '' else {}

        module.apply_baseline(api, module.load_policy())
        self.assertGreater(len(writes), 0)
        for _, payload in writes:
            self.assertNotIn('visibility', payload)
            self.assertNotIn('private', payload)
            self.assertNotIn('security_and_analysis', payload)
        repository = next(payload for endpoint, payload in writes if endpoint == '')
        self.assertTrue(repository['has_pull_requests'])
        self.assertEqual('collaborators_only', repository['pull_request_creation_policy'])

    def test_baseline_does_not_resubmit_org_managed_fork_policy(self):
        module = self.load()
        policy = module.load_policy()
        repository = dict(policy['repository'], private=True, pull_request_creation_policy='all')
        writes = []

        def api(endpoint, method='GET', data=None):
            if method != 'GET':
                writes.append((endpoint, data))
            return repository if endpoint == '' else {}

        module.apply_baseline(api, policy)
        repository_patch = next(payload for endpoint, payload in writes if endpoint == '')
        self.assertEqual({'pull_request_creation_policy': 'collaborators_only'}, repository_patch)

    def test_publication_audit_is_read_only_and_rejects_retained_runs_or_incomplete_inventory(self):
        module = self.load()
        calls = []

        def api(endpoint, method='GET', data=None):
            calls.append(method)
            if endpoint == '':
                return {'private': True, 'id': 123}
            if endpoint.startswith('/actions/workflows'):
                return {'total_count': 1, 'workflows': [{'path': '.github/workflows/deploy-infra.yml', 'state': 'active'}]}
            if endpoint.startswith('/actions/runs'):
                return {'total_count': 4}
            if endpoint.startswith('/actions/artifacts'):
                return {'total_count': 2}
            if endpoint.startswith('/environments'):
                return {'total_count': 0, 'environments': []}
            if endpoint.startswith('orgs/'):
                raise RuntimeError('Organization audit permission unavailable')
            return {'total_count': 1}

        report = module.publication_github_audit(api)
        self.assertFalse(report['ok'])
        self.assertEqual({'GET'}, set(calls))
        outcomes = {item['control']: item['ok'] for item in report['checks']}
        self.assertFalse(outcomes['privileged-workflows-frozen'])
        self.assertFalse(outcomes['all-runs-drained-and-historical-records-removed'])
        self.assertFalse(outcomes['repository-credential-metadata-complete'])
        self.assertFalse(outcomes['organization-credential-metadata-complete'])

    def test_publication_audit_inventories_organization_dependabot_grants(self):
        module = self.load()
        endpoint = 'orgs/CraftedSignal/dependabot/secrets'
        for visibility in ('all', 'private', 'selected'):
            with self.subTest(visibility=visibility):
                # Dependabot grants are checked independently of Actions grants.
                api, calls = self.publication_fixture({
                    endpoint + '?per_page=100': {'total_count': 1, 'secrets': [
                        {'name': 'GCP_SERVICE_ACCOUNT', 'visibility': visibility}]},
                    endpoint + '/GCP_SERVICE_ACCOUNT/repositories?per_page=100': {
                        'total_count': 1, 'repositories': [{'id': 123}]},
                })
                report = module.publication_github_audit(api)
                self.assertTrue(report['ok'])
                outcomes = {item['control']: item['ok'] for item in report['checks']}
                self.assertTrue(outcomes['organization-dependabot-credential-metadata-complete'])
                self.assertTrue(all(method == 'GET' for _, method in calls))

    def test_publication_audits_inventory_org_secrets_without_exposing_names(self):
        module = self.load()
        endpoint = 'orgs/CraftedSignal/actions/secrets'
        for expected_private in (True, False):
            for name in ('GCP_SERVICE_ACCOUNT', 'GCP_WORKLOAD_IDENTITY_PROVIDER'):
                for visibility in ('all', 'private', 'selected'):
                    with self.subTest(expected_private=expected_private, name=name, visibility=visibility):
                        api, calls = self.publication_fixture({
                            '': {'private': expected_private, 'id': 123},
                            endpoint + '?per_page=100': {'total_count': 1, 'secrets': [
                                {'name': name, 'visibility': visibility}]},
                            endpoint + '/' + name + '/repositories?per_page=100': {
                                'total_count': 1, 'repositories': [{'id': 123}]},
                        })
                        report = module.publication_github_audit(api, expected_private=expected_private)
                        self.assertTrue(report['ok'])
                        self.assertTrue(next(x['ok'] for x in report['checks'] if x['control'] == 'organization-credential-metadata-complete'))
                        self.assertNotIn(name, json.dumps(report))
                        self.assertTrue(all(method == 'GET' for _, method in calls))

    def test_publication_audit_allows_dependabot_secrets_selected_for_other_repositories(self):
        api, calls = self.publication_fixture({
            'orgs/CraftedSignal/dependabot/secrets?per_page=100': {'total_count': 1, 'secrets': [
                {'name': 'OTHER_REPOSITORY_ONLY', 'visibility': 'selected'}]},
            'orgs/CraftedSignal/dependabot/secrets/OTHER_REPOSITORY_ONLY/repositories?per_page=100': {
                'total_count': 1, 'repositories': [{'id': 456}]},
        })
        self.assertTrue(self.load().publication_github_audit(api)['ok'])
        self.assertIn(('orgs/CraftedSignal/dependabot/secrets/OTHER_REPOSITORY_ONLY/repositories?per_page=100', 'GET'), calls)

    def test_publication_audit_fails_closed_for_inaccessible_or_incomplete_dependabot_inventory(self):
        endpoint = 'orgs/CraftedSignal/dependabot/secrets'
        selected = {'total_count': 1, 'secrets': [{'name': 'SELECTED', 'visibility': 'selected'}]}
        scenarios = [
            {endpoint + '?per_page=100': RuntimeError('Organization audit permission unavailable')},
            {endpoint + '?per_page=100': {'total_count': 2, 'secrets': []}},
            {endpoint + '?per_page=100': selected,
             endpoint + '/SELECTED/repositories?per_page=100': RuntimeError('Selected repository audit unavailable')},
            {endpoint + '?per_page=100': selected,
             endpoint + '/SELECTED/repositories?per_page=100': {'total_count': 2, 'repositories': [{'id': 456}]}},
            {endpoint + '?per_page=100': {'total_count': 1, 'secrets': [{'name': 'UNKNOWN', 'visibility': 'unknown'}]}},
        ]
        for overrides in scenarios:
            with self.subTest(scenario=list(overrides)):
                api, _ = self.publication_fixture(overrides)
                report = self.load().publication_github_audit(api)
                self.assertFalse(report['ok'])
                check = next(item for item in report['checks'] if item['control'] ==
                             'organization-dependabot-credential-metadata-complete')
                self.assertFalse(check['ok'])
                self.assertIn('unavailable', check)

    def test_policy_requires_checked_pr_without_manual_approval_and_binds_check_identity(self):
        policy = self.load().load_policy()
        ruleset = policy['public_ruleset']
        # The organization owner role is the only exemption; GitHub reports its actor_id as null.
        self.assertEqual([{'actor_id': None, 'actor_type': 'OrganizationAdmin', 'bypass_mode': 'always'}],
                         ruleset['bypass_actors'])
        rules = {rule['type']: rule.get('parameters', {}) for rule in ruleset['rules']}
        self.assertIn('deletion', rules)
        self.assertIn('non_fast_forward', rules)
        self.assertEqual(0, rules['pull_request']['required_approving_review_count'])
        self.assertFalse(rules['pull_request']['require_code_owner_review'])
        self.assertFalse(rules['pull_request']['require_extra_approval_for_unattributed_changes'])
        self.assertFalse(rules['pull_request']['require_last_push_approval'])
        self.assertEqual([{'context': name, 'integration_id': 15368} for name in [
            'repository-checks', 'secret-scan', 'Manifest and workflow validation',
            'Terraform validation (prod)', 'Terraform validation (shared)']],
                         rules['required_status_checks']['required_status_checks'])

    def test_public_audit_accepts_only_the_organization_owner_review_bypass(self):
        module = self.load()
        policy = module.load_policy()
        owner = {'actor_id': None, 'actor_type': 'OrganizationAdmin', 'bypass_mode': 'always'}
        team = {'actor_id': 42, 'actor_type': 'Team', 'bypass_mode': 'always'}

        def ruleset_ok(bypass_actors):
            live = dict(policy['public_ruleset'], id=7, source_type='Repository', source=module.REPOSITORY,
                        bypass_actors=bypass_actors, current_user_can_bypass='always')

            def api(endpoint, method='GET', data=None):
                self.assertEqual('GET', method)
                if endpoint == '':
                    return {'private': False}
                if endpoint == '/rulesets?per_page=100':
                    return [{'id': 7, 'name': live['name'], 'source_type': 'Repository', 'source': module.REPOSITORY}]
                return live if endpoint == '/rulesets/7' else {}

            report = module.audit(api, policy, public=True)
            return next(check for check in report['checks'] if check['control'] == 'public-main-ruleset')['ok']

        self.assertTrue(ruleset_ok([owner]))
        for drift in ([], [owner, team], [team], [dict(owner, bypass_mode='exempt')]):
            with self.subTest(bypass_actors=drift):
                self.assertFalse(ruleset_ok(drift))

    def test_audit_comparison_detects_fork_token_drift_and_unexpected_action_allowlist(self):
        module = self.load()
        self.assertFalse(module.matches({'send_write_tokens_to_workflows': True},
                                        {'send_write_tokens_to_workflows': False}))
        self.assertFalse(module.matches({'patterns_allowed': ['actions/checkout@*', 'unknown/action@*']},
                                        {'patterns_allowed': ['actions/checkout@*']}))
        self.assertTrue(module.matches({'sha_pinning_required': True, 'extra': 'retained'},
                                       {'sha_pinning_required': True}))


if __name__ == '__main__':
    unittest.main()
