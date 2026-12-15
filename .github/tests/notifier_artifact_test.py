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

    def test_only_the_registry_download_redirect_is_followed_and_without_credentials(self):
        m = self.module
        import urllib.request
        host = 'https://europe-west1-docker.pkg.dev'
        blob = host + '/v2/project/repository/image/blobs/sha256:' + 'a' * 64
        download = host + '/artifacts-downloads/namespaces/project/repositories/repository/downloads/opaque'
        def redirect(origin, target, code=302, authorized=True):
            request = urllib.request.Request(origin, headers={'Authorization': 'Bearer secret'} if authorized else {})
            return m.RegistryRedirect().redirect_request(request, None, code, 'Found', {}, target)

        followed = redirect(blob, download)
        self.assertEqual(followed.full_url, download)
        self.assertEqual(followed.get_method(), 'GET')
        self.assertEqual(dict(followed.header_items()), {})
        self.assertIsNone(followed.data)

        rejected = {
            'another host': (blob, 'https://example.com/artifacts-downloads/x'),
            'host suffix': (blob, host + '.example.com/artifacts-downloads/x'),
            'user info': (blob, 'https://user@europe-west1-docker.pkg.dev/artifacts-downloads/x'),
            'another port': (blob, host + ':8443/artifacts-downloads/x'),
            'plain http': (blob, 'http://europe-west1-docker.pkg.dev/artifacts-downloads/x'),
            'another path': (blob, host + '/v2/project/repository/image/blobs/sha256:' + 'b' * 64),
            'prefix lookalike': (blob, host + '/artifacts-downloads-other/x'),
            'another project': (blob, download.replace('namespaces/project/', 'namespaces/other/')),
            'another repository': (blob, download.replace('repositories/repository/', 'repositories/other/')),
            'extra segment': (blob, download + '/more'),
            'path traversal': (blob, host + '/artifacts-downloads/../v2/x'),
            'encoded traversal': (blob, host + '/artifacts-downloads/%2e%2e/v2/x'),
            'query': (blob, download + '?alt=media'),
            'fragment': (blob, download + '#part'),
            'manifest request': (host + '/v2/project/repository/image/manifests/sha256:' + 'a' * 64, download),
            'token request': (host + '/v2/token', download),
            'plain http origin': (blob.replace('https://', 'http://'), download),
        }
        for name, (origin, target) in rejected.items():
            with self.subTest(name), self.assertRaises(ValueError):
                redirect(origin, target)
        for code in (301, 303, 307, 308):
            with self.subTest(code=code), self.assertRaises(ValueError):
                redirect(blob, download, code=code)
        # The followed request carries no credentials, and it may not redirect again.
        with self.assertRaises(ValueError):
            redirect(download, download, authorized=False)
        with self.assertRaises(ValueError):
            redirect(blob, download, authorized=False)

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
        values = [{'config': {'scanner_name': 'govulncheck', 'scanner_version': 'v1.11.0', 'scan_mode': 'binary', 'scan_level': 'symbol', 'db': 'https://vuln.go.dev', 'db_last_modified': '2026-12-11T21:51:05Z'}}, {'SBOM': {'go_version': 'go1.27.5', 'modules': [{'path': 'stdlib'}]}}]
        api.verify_govuln(values)
        for bad in ([], values[1:], values + [{'finding': {}}], values + [{'error': 'failure'}]):
            with self.assertRaises(ValueError): api.verify_govuln(bad)
        # The scan must have read the official live database, not a mirror or file.
        for source in (None, '', 'https://example.com', 'file:///tmp/vulndb', 'https://vuln.go.dev/'):
            other = copy.deepcopy(values)
            if source is None: del other[0]['config']['db']
            else: other[0]['config']['db'] = source
            with self.subTest(source=source), self.assertRaises(ValueError): api.verify_govuln(other)

    def test_go_vulnerability_database_age_is_a_sanity_bound(self):
        api = self.api()
        import datetime
        def modified(days):
            return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()
        # The database changes only when a report is published; four quiet
        # days are normal and must not block a release.
        api.fresh(modified(4), api.GO_VULNDB_MAX_AGE)
        api.fresh(modified(29), api.GO_VULNDB_MAX_AGE)
        for days in (31, 400, -1):
            with self.subTest(days=days), self.assertRaises(ValueError): api.fresh(modified(days), api.GO_VULNDB_MAX_AGE)
        self.assertEqual(api.GO_VULNDB_MAX_AGE, 30 * 86400)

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
