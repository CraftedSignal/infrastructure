import copy
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / '.github/scripts/notifier-artifact.py'

class NotifierArtifactTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if SCRIPT.exists():
            spec = importlib.util.spec_from_file_location('notifier_artifact', SCRIPT)
            cls.module = importlib.util.module_from_spec(spec); spec.loader.exec_module(cls.module)
        else: cls.module = None

    def api(self):
        self.assertIsNotNone(self.module, 'artifact gate must exist')
        return self.module

    def test_tar_safety_and_duplicate_paths(self):
        api = self.api()
        for name, kind, link, mode in (('../escape', tarfile.REGTYPE, '', 0o644),
              ('/escape', tarfile.REGTYPE, '', 0o644), ('app/.wh.feed-notifier', tarfile.REGTYPE, '', 0o644),
              ('app/x', tarfile.FIFOTYPE, '', 0o644), ('app/x', tarfile.SYMTYPE, '../../escape', 0o644),
              ('app/x', tarfile.LNKTYPE, '/escape', 0o644), ('app/x', tarfile.REGTYPE, '', 0o4755)):
            with self.subTest(name=name, kind=kind):
                member = tarfile.TarInfo(name); member.type = kind; member.linkname = link; member.mode = mode
                with self.assertRaises(ValueError): api.safe_member(member)
        member = tarfile.TarInfo('app/feed-notifier'); member.mode = 0o555
        api.safe_member(member)
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w') as archive:
            archive.addfile(member); archive.addfile(member)
        with self.assertRaises(ValueError): api.layer_inventory(data.getvalue())

    def test_trivy_requires_actual_image_binary_and_complete_clean_results(self):
        api = self.api()
        report = {'SchemaVersion': 2, 'ArtifactType': 'container_image',
                  'Trivy': {'Version': '0.77.0'}, 'Metadata': {'ImageID': 'sha256:config'},
                  'Results': [{'Target': 'app/feed-notifier', 'Class': 'lang-pkgs', 'Type': 'gobinary',
                               'Packages': [{'Name': n, 'Version': v} for n, v in api.RELEASE['modules'].items()] + [{'Name': 'stdlib', 'Version': 'v1.27.5'}] + [{'Name': 'module' + str(i), 'Version': 'v1.0.0'} for i in range(29)]}]}
        api.verify_trivy(report, 'sha256:config')
        for mutate in (lambda r: r.update(Results=[]), lambda r: r['Metadata'].update(ImageID='wrong'),
                       lambda r: r['Results'][0].update(Packages=[]),
                       lambda r: r['Results'][0]['Packages'].pop(),
                       lambda r: r['Trivy'].update(Version='0.76.0'),
                       lambda r: r['Results'][0]['Packages'][0].update(Version='wrong'),
                       lambda r: r['Results'][0].update(Vulnerabilities=[{'Severity': 'LOW', 'FixedVersion': ''}]),
                       lambda r: r['Results'][0].update(Secrets=[{'Severity': 'LOW'}]),
                       lambda r: r['Results'][0].update(Vulnerabilities={}),
                       lambda r: r['Results'][0].update(Target='elsewhere')):
            bad = copy.deepcopy(report); mutate(bad)
            with self.assertRaises(ValueError): api.verify_trivy(bad, 'sha256:config')

    def test_govulncheck_must_have_config_sbom_and_no_findings(self):
        api = self.api()
        values = [{'config': {'scanner_name': 'govulncheck', 'scanner_version': 'v1.11.0', 'scan_mode': 'binary', 'scan_level': 'symbol', 'db_last_modified': '2026-12-11T21:51:05Z'}}, {'SBOM': {'go_version': 'go1.27.5', 'modules': [{'path': 'stdlib'}]}}]
        api.verify_govuln(values)
        for bad in ([], values[1:], values + [{'finding': {}}], values + [{'error': 'failure'}]):
            with self.assertRaises(ValueError): api.verify_govuln(bad)

    def test_sbom_requires_packages_manifest_and_exact_executable_hash(self):
        api = self.api()
        release = api.RELEASE
        value = {'spdxVersion': 'SPDX-2.3', 'packages': [{'name': 'notifier', 'checksums': [{'algorithm': 'SHA256', 'checksumValue': release['digest'][7:]}]}],
                 'files': [{'fileName': '/app/feed-notifier', 'checksums': [{'algorithm': 'SHA256', 'checksumValue': release['binary_sha256']}]}]}
        value['packages'] += [{'name': n, 'versionInfo': v} for n, v in release['modules'].items()] + [{'name': 'module' + str(i), 'versionInfo': 'v1.0.0'} for i in range(30)]
        api.verify_sbom(value)
        missing = copy.deepcopy(value); missing['packages'].pop()
        with self.assertRaises(ValueError): api.verify_sbom(missing)
        wrong = copy.deepcopy(value); wrong['packages'][1]['versionInfo'] = 'wrong'
        with self.assertRaises(ValueError): api.verify_sbom(wrong)
        for field in ('packages', 'files'):
            bad = copy.deepcopy(value); bad[field] = []
            with self.assertRaises(ValueError): api.verify_sbom(bad)
        bad = copy.deepcopy(value); bad['files'][0]['checksums'][0]['checksumValue'] = 'wrong'
        with self.assertRaises(ValueError): api.verify_sbom(bad)

    def test_buildinfo_exact_revision_toolchain_modules_and_clean_static_build(self):
        api = self.api(); release = api.RELEASE
        text = 'binary: go1.27.5\n\tpath\tgithub.com/craftedsignal/ti-bot/cmd/notifier\n'
        text += ''.join('\tdep\t%s\t%s\th1:x\n' % pair for pair in release['modules'].items())
        text += ''.join('\tbuild\t%s=%s\n' % pair for pair in {'vcs.revision': release['source_revision'], 'vcs.modified': 'false', 'CGO_ENABLED': '0', 'GOOS': 'linux', 'GOARCH': 'amd64', '-trimpath': 'true'}.items())
        api.verify_buildinfo(text)
        for old, new in (('go1.27.5', 'go1.27.4'), ('vcs.modified=false', 'vcs.modified=true'), ('CGO_ENABLED=0', 'CGO_ENABLED=1'), ('v0.64.0', 'v0.63.0'), (release['source_revision'], '0'*40)):
            with self.assertRaises(ValueError): api.verify_buildinfo(text.replace(old, new))

if __name__ == '__main__': unittest.main()
