import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / 'scripts' / 'configure-review-environments.py'

def load_script():
    if not SCRIPT.exists():
        raise AssertionError('Review environment command is missing')
    spec = importlib.util.spec_from_file_location('configure_review_environments', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class FakeAPI:
    def __init__(self):
        self.repo = {'id':1477651392,'full_name':'CraftedSignal/infrastructure','owner':{'id':217312886},'private':False,'default_branch':'main'}
        self.members = [{'id':1,'login':'a','type':'User'},{'id':2,'login':'b','type':'User'}]
        self.permissions = {'a': 'admin','b': 'write'}
        self.variables = []
        self.protected = True
        self.envs = {}
        self.writes = []
        self.variable_writes = []
        self.corrupt_readback = False
    def __call__(self, path, method='GET', data=None):
        if path == 'repository': return dict(self.repo)
        if path == 'branches/main': return {'protected':self.protected}
        if path == 'actions/variables?per_page=100&page=1': return {'total_count':len(self.variables),'variables':self.variables}
        if path == 'actions/variables' and method == 'POST':
            self.variable_writes.append(data); self.variables.append(data); return {}
        if path == 'orgs/CraftedSignal/teams/engineering/members?per_page=100&page=1': return self.members
        if path.startswith('collaborators/'):
            name=path.split('/')[1]; member=next(x for x in self.members if x['login']==name)
            return {'permission':self.permissions[name], 'user':{'id':member['id'],'login':name}}
        if path == 'environments?per_page=100&page=1': return {'total_count':len(self.envs),'environments':[{'name':x} for x in self.envs]}
        if path.startswith('environments/'):
            name=path.split('/')[1]
            if method == 'PUT':
                self.writes.append((name,data))
                self.envs[name]={'name':name,'can_admins_bypass':data.get('can_admins_bypass',True),'deployment_branch_policy':data['deployment_branch_policy'],
                  'protection_rules':[{'type':'required_reviewers','prevent_self_review':data['prevent_self_review'],
                    'reviewers':[{'type':r['type'],'reviewer':{'id':r['id']}} for r in data['reviewers']]}]}
                return self.envs[name]
            value=self.envs[name]
            if self.corrupt_readback:
                return {'name':name,'deployment_branch_policy':None,'protection_rules':[]}
            return value
        raise AssertionError((path,method))

class ReviewEnvironmentsTest(unittest.TestCase):
    def setUp(self): self.m=load_script(); self.api=FakeAPI()
    def test_creates_reviewers_and_verifies_both_environments(self):
        self.m.configure(self.api)
        self.assertEqual(len(self.api.writes),2)
        self.assertEqual(self.api.variable_writes,[{'name':'PUBLIC_INFRA_EXECUTION_ENABLED','value':'false'}])
        for name,data in self.api.writes:
            self.assertTrue(data['prevent_self_review'])
            self.assertIs(data['can_admins_bypass'],False)
            self.assertEqual(data['reviewers'],[{'type':'User','id':1},{'type':'User','id':2}])
            self.assertEqual(data['deployment_branch_policy'],{'protected_branches':True,'custom_branch_policies':False})
    def test_refuses_private_unknown_or_wrong_repository_without_writes(self):
        for field,value in [('private',True),('private',None),('id',123),('full_name','Other/repo'),('default_branch','other')]:
            with self.subTest(field=field,value=value):
                api=FakeAPI();api.repo[field]=value
                with self.assertRaises(RuntimeError): self.m.configure(api)
                self.assertEqual(api.writes,[])
                self.assertEqual(api.variable_writes,[])
    def test_refuses_enabled_or_ambiguous_execution_flag(self):
        for value in ('true','TRUE','', 'yes'):
            api=FakeAPI();api.variables=[{'name':'PUBLIC_INFRA_EXECUTION_ENABLED','value':value}]
            with self.assertRaises(RuntimeError):self.m.configure(api)
            self.assertEqual(api.writes,[])
    def test_refuses_unprotected_main_or_insufficient_humans(self):
        for change in ('branch','one','bot','access','too_many'):
            api=FakeAPI()
            if change=='branch':api.protected=False
            if change=='one':api.members=api.members[:1]
            if change=='bot':api.members[1]['type']='Bot'
            if change=='access':api.permissions['b']='none'
            if change=='too_many':api.members=[{'id':i,'login':str(i),'type':'User'} for i in range(7)]
            with self.assertRaises(RuntimeError):self.m.configure(api)
            self.assertEqual(api.writes,[])
    def test_existing_unexpected_environment_fails_before_any_write(self):
        self.api.envs['terraform-review-prod']={'name':'terraform-review-prod','deployment_branch_policy':None,'protection_rules':[]}
        with self.assertRaises(RuntimeError):self.m.configure(self.api)
        self.assertEqual(self.api.writes,[])
    def test_readback_mismatch_fails(self):
        self.api.corrupt_readback=True
        with self.assertRaises(RuntimeError):self.m.configure(self.api)
    def test_administrator_bypass_is_rejected(self):
        self.m.configure(self.api)
        self.api.writes=[]
        self.api.envs['terraform-review-prod']['can_admins_bypass']=True
        with self.assertRaises(RuntimeError): self.m.configure(self.api)
        self.assertEqual(self.api.writes,[])
    def test_existing_matching_environment_is_not_updated(self):
        self.m.configure(self.api);self.api.writes=[]
        self.m.configure(self.api)
        self.assertEqual(self.api.writes,[])

if __name__=='__main__':unittest.main()
