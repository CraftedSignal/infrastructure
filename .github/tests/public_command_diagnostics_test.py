import os
import pathlib
import subprocess
import tempfile
import unittest
import json

ROOT = pathlib.Path(__file__).resolve().parents[2]
SECRET = 'SYNTHETIC_CONFIDENTIAL_DIAGNOSTIC'
DIGEST = 'sha256:' + 'a' * 64

def step(path, name):
    parser = "obj=YAML.safe_load(File.read(ARGV[0]), aliases:true); print JSON.generate(obj)"
    obj = json.loads(subprocess.check_output(['ruby','-ryaml','-rjson','-e',parser,str(ROOT/path)]))
    if path.startswith('.github/actions/'):
        steps = obj['runs']['steps']
    else:
        steps = [step for job in obj['jobs'].values() for step in job.get('steps', [])]
    return next(s['run'] for s in steps if s.get('name') == name)

class PublicCommandDiagnostics(unittest.TestCase):
    def run_script(self, script, command, private, fail=False, extra=None):
        with tempfile.TemporaryDirectory() as d:
            directory = pathlib.Path(d)
            fake = directory / command
            fake.write_text('''#!/bin/bash
set -eu
if [[ "$0" == */git ]]; then [[ "${FAIL_GIT:-0}" != 1 ]] || { echo "$SECRET" >&2; exit 36; }; exit 0; fi
if [[ "$0" == */kubectl ]]; then touch "$RUNNER_TEMP/kubectl-called"; fi
case "$*" in
  *"image inspect"*)
    if [[ "${FAIL_INSPECT:-0}" == 1 ]]; then echo "$SECRET" >&2; exit 31; fi
    if [[ "${MISMATCH_TARGET:-0}" == 1 && "$*" == *"x.pkg.dev"* ]]; then echo "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"; else echo "$DIGEST"; fi
    exit 0;;
  *"image tag"*)
    echo "$SECRET"; echo "$SECRET" >&2
    if [[ "${FAIL_TAG:-0}" == 1 ]]; then exit 32; fi
    exit 0;;
  *"image push"*)
    echo "$SECRET"; echo "$SECRET" >&2
    [[ "${FAIL_PUSH:-0}" != 1 ]] || exit 33
    echo "image: digest: $DIGEST size: 123"; exit 0;;
  *"imagetools create"*)
    echo "$SECRET"; echo "$SECRET" >&2
    [[ "${FAIL_COPY:-0}" != 1 ]] || exit 34
    printf '{"containerimage.descriptor":{"digest":"%s"}}' "$DIGEST" > "$REGISTRY_COPY_METADATA"
    exit 0;;
  *)
    echo "$SECRET"; echo "$SECRET" >&2
    [[ "${FAIL_COMMAND:-0}" != 1 ]] || exit 35
    exit 0;;
esac
''')
            fake.chmod(0o700)
            if command == 'kubectl':
                git = directory / 'git'; git.symlink_to(fake)
            env = dict(os.environ, PATH=d+os.pathsep+os.environ['PATH'], REPOSITORY_PRIVATE=private,
                       SECRET=SECRET, DIGEST=DIGEST, RUNNER_TEMP=d, GITHUB_OUTPUT=str(directory/'output'),
                       REGISTRY_COPY_METADATA=str(directory/'metadata.json'), SOURCE_IMAGE_ID=DIGEST,
                       SOURCE_IMAGE='ghcr.io/craftedsignal/threat-bot@'+DIGEST,
                       TARGET_IMAGE=('europe-west1-docker.pkg.dev/craftedsignal-shared/craftedsignal/threat-bot:v0.1.0' if 'imagetools' in script else 'x.pkg.dev/project/image:tag'),
                       IMAGE_DIGEST=DIGEST, HELM_CHART_PATH='chart', FAIL_COMMAND='1' if fail else '0',
                       FAIL_PUSH='1' if fail else '0', FAIL_COPY='1' if fail else '0')
            env.update(extra or {})
            result=subprocess.run(['bash','-c',script],env=env,text=True,capture_output=True)
            output=(directory/'output').read_text() if (directory/'output').exists() else ''
            temps=list(directory.glob('publish-image.*'))
            return result,output,temps,(directory/'kubectl-called').exists()
    def test_public_shell_diagnostics_are_hidden_on_success_and_failure(self):
        cases=[('.github/workflows/deploy-app.yml','Deploy with Helm','helm'),
               ('.github/workflows/deploy-threat-bot.yml','Apply committed manifests','kubectl'),
               ('.github/actions/publish-image/action.yml','Publish scanned image','docker'),
               ('.github/actions/mirror-image/action.yml','Preserve and verify the upstream digest','docker')]
        for path,name,command in cases:
            for private in ('false',''):
                for fail in (False,True):
                    with self.subTest(path=path,private=private,fail=fail):
                        result,output,temps,_=self.run_script(step(path,name),command,private,fail)
                        self.assertEqual(result.returncode == 0, not fail, result.stderr)
                        self.assertNotIn(SECRET,result.stdout+result.stderr+output)
                        self.assertEqual(temps,[])
                        if fail: self.assertTrue(result.stderr or result.stdout)
                        if not fail and command == 'docker': self.assertIn('image-digest='+DIGEST,output)
    def test_failed_public_inspection_or_tag_hides_diagnostics(self):
        path='.github/actions/publish-image/action.yml'
        for name,fault in [('Resolve immutable source image','FAIL_INSPECT'),('Publish scanned image','FAIL_INSPECT'),('Publish scanned image','FAIL_TAG')]:
            with self.subTest(name=name,fault=fault):
                result,output,_,_=self.run_script(step(path,name),'docker','false',extra={fault:'1'})
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn(SECRET,result.stdout+result.stderr+output)
                self.assertIn('::error::',result.stdout+result.stderr)
                self.assertNotIn('image-digest=',output)

    def test_target_digest_mismatch_and_dirty_manifest_fail_closed(self):
        result,output,_,_=self.run_script(step('.github/actions/publish-image/action.yml','Publish scanned image'),'docker','false',extra={'MISMATCH_TARGET':'1'})
        self.assertNotEqual(result.returncode,0)
        self.assertNotIn('image-digest=',output)
        result,_,_,called=self.run_script(step('.github/workflows/deploy-threat-bot.yml','Apply committed manifests'),'kubectl','false',extra={'FAIL_GIT':'1'})
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(called)
        self.assertNotIn(SECRET,result.stdout+result.stderr)

    def test_private_output_is_preserved(self):
        cases=[('.github/workflows/deploy-app.yml','Deploy with Helm','helm'),
               ('.github/workflows/deploy-threat-bot.yml','Apply committed manifests','kubectl'),
               ('.github/actions/publish-image/action.yml','Publish scanned image','docker'),
               ('.github/actions/mirror-image/action.yml','Preserve and verify the upstream digest','docker')]
        for path,name,command in cases:
            with self.subTest(path=path):
                result,_,_,_=self.run_script(step(path,name),command,'true')
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn(SECRET,result.stdout+result.stderr)

if __name__ == '__main__': unittest.main()
