#!/usr/bin/env python3
"""Verify reviewed notifier bytes without running private application code.

All pulled material and scanner reports stay runner-local. No provenance,
Dockerfile execution, reproducibility or runtime health claim is made here.
"""
import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import struct
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request

RELEASE = json.loads((Path(__file__).resolve().parents[1] / 'releases/notifier-8e5ce59.json').read_text())
MAX_BLOB = 256 * 1024 * 1024
GO_VULNDB = 'https://vuln.go.dev'
# govulncheck reads the live database on every run and reports only when its
# content last changed. That happens when a report is published, not on a
# schedule, so several quiet days are normal. The bound only rejects a
# database that has plainly stopped moving.
GO_VULNDB_MAX_AGE = 30 * 86400


def require(condition):
    if not condition: raise ValueError('artifact verification failed')


def sha(body): return hashlib.sha256(body).hexdigest()


def encoded(value): return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def selected(name):
    return name in {'etc', 'etc/ssl', 'etc/ssl/certs', 'etc/passwd', 'etc/group',
                    'etc/ssl/certs/ca-certificates.crt', 'usr', 'usr/share', 'usr/share/zoneinfo'} or name.startswith('usr/share/zoneinfo/')


def safe_member(member):
    name = member.name
    require(name and not name.startswith('/') and str(PurePosixPath(name)) == name and '..' not in PurePosixPath(name).parts)
    require(not any(p.startswith('.wh.') for p in PurePosixPath(name).parts))
    require(member.isdir() or member.isreg() or member.islnk() or member.issym())
    require(not member.mode & 0o6000)
    if member.islnk() or member.issym():
        link = member.linkname
        require(link and not link.startswith('/') and '..' not in PurePosixPath(link).parts)
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), link)) if member.issym() else link
        require(selected(name) and selected(resolved))


def layer_inventory(body, selected_only=False):
    require(len(body) <= MAX_BLOB)
    inventory, binary, seen = {}, None, set()
    with tarfile.open(fileobj=io.BytesIO(body), mode='r:') as archive:
        for member in archive:
            if selected_only and not selected(member.name): continue
            safe_member(member)
            require(member.name not in seen)
            seen.add(member.name)
            content = archive.extractfile(member).read() if member.isreg() else None
            inventory[member.name] = {'type': member.type.decode('ascii'), 'mode': member.mode,
                                      'uid': member.uid, 'gid': member.gid, 'size': member.size,
                                      'link': member.linkname, 'sha256': sha(content) if content is not None else None}
            if member.name == RELEASE['binary_path']:
                require(member.isreg() and member.mode == 0o555 and member.uid == member.gid == 0)
                binary = content
        # tarfile stops at the terminator; reject hidden trailing payload.
        require(not any(body[archive.offset:]))
    return inventory, binary


def load_blob(layout, descriptor):
    digest = descriptor.get('digest', '')
    require(re.fullmatch(r'sha256:[0-9a-f]{64}', digest) is not None)
    body = (layout / 'blobs/sha256' / digest[7:]).read_bytes()
    require(len(body) == descriptor['size'] and len(body) <= MAX_BLOB and sha(body) == digest[7:])
    return body


def inspect(layout, digest, candidate):
    index = json.loads((layout / 'index.json').read_text())
    require(len(index['manifests']) == 1 and index['manifests'][0]['digest'] == digest)
    manifest = json.loads(load_blob(layout, index['manifests'][0]))
    require(manifest['schemaVersion'] == 2 and isinstance(manifest['layers'], list))
    config = json.loads(load_blob(layout, manifest['config']))
    require(config['os'] == 'linux' and config['architecture'] == 'amd64' and config['rootfs']['type'] == 'layers')
    require(len(manifest['layers']) == len(config['rootfs']['diff_ids']))
    inventory, binary = {}, None
    for descriptor, diff_id in zip(manifest['layers'], config['rootfs']['diff_ids']):
        require(descriptor['mediaType'] in ('application/vnd.oci.image.layer.v1.tar+gzip', 'application/vnd.docker.image.rootfs.diff.tar.gzip'))
        compressed = load_blob(layout, descriptor)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            body = stream.read(MAX_BLOB + 1)
        require(len(body) <= MAX_BLOB and 'sha256:' + sha(body) == diff_id)
        entries, executable = layer_inventory(body, selected_only=not candidate)
        inventory.update(entries)
        if executable is not None:
            require(binary is None)
            binary = executable
    if candidate:
        require(binary is not None and sha(binary) == RELEASE['binary_sha256'])
        require(binary[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', binary, 18)[0] == 62)
        offset = struct.unpack_from('<Q', binary, 32)[0]
        stride, count = struct.unpack_from('<HH', binary, 54)
        require(stride >= 56 and count > 0 and offset + stride * count <= len(binary))
        require(all(struct.unpack_from('<I', binary, offset + i * stride)[0] not in (2, 3) for i in range(count)))
        require(set(inventory) == {n for n in inventory if selected(n)} | {'app', RELEASE['binary_path']})
        require(inventory['app'] == {'type': '5', 'mode': 0o755, 'uid': 0, 'gid': 0, 'size': 0, 'link': '', 'sha256': None})
    assets = {name: entry for name, entry in inventory.items() if selected(name)}
    for name, entry in assets.items():
        if entry['type'] == '1': require(entry['link'] in assets and assets[entry['link']]['type'] == '0')
    require(len(assets) == RELEASE['runtime_asset_entries'] and sha(encoded(assets)) == RELEASE['runtime_inventory_sha256'])
    return assets, config, binary, manifest['config']['digest']


BLOB_REQUEST = re.compile(r'/v2/([a-z0-9-]+)/([a-z0-9._-]+)/[a-z0-9._/-]+/blobs/sha256:[0-9a-f]{64}')
BLOB_DOWNLOAD = re.compile(r'/artifacts-downloads/namespaces/([a-z0-9-]+)/repositories/([a-z0-9._-]+)/downloads/[A-Za-z0-9_-]+')


class RegistryRedirect(urllib.request.HTTPRedirectHandler):
    """Follow only Artifact Registry's own blob download redirect.

    The registry answers a request for a larger blob with one 302 to a
    short-lived download path on the same host, for the same repository. That
    path needs no credential, so the bearer token goes to the registry API
    only and the followed request cannot redirect again. Every blob is still
    checked against the digest and size in the verified manifest."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        source, target = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        blob, download = BLOB_REQUEST.fullmatch(source.path), BLOB_DOWNLOAD.fullmatch(target.path)
        if not (code == 302 and req.has_header('Authorization') and blob and download
                and source.scheme == target.scheme == 'https' and source.netloc == target.netloc
                and blob.groups() == download.groups() and not target.query and not target.fragment):
            raise ValueError('registry redirect not permitted')
        return urllib.request.Request(newurl, method='GET')


def fetch_layout(layout, digest):
    # The existing workflow identity is the only credential source. Never
    # persist or print a token, run an image, or fall back to another identity.
    token = subprocess.check_output(['gcloud', 'auth', 'print-access-token'], stderr=subprocess.DEVNULL, text=True).strip()
    require(token and '\n' not in token)
    host, repository = RELEASE['image'].split('/', 1)
    opener = urllib.request.build_opener(RegistryRedirect)
    def fetch(path):
        request = urllib.request.Request('https://' + host + '/v2/' + repository + '/' + path,
            headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'})
        with opener.open(request, timeout=120) as response:
            data = response.read(MAX_BLOB + 1)
        require(len(data) <= MAX_BLOB)
        return data
    layout.mkdir(mode=0o700)
    blobs = layout / 'blobs/sha256'; blobs.mkdir(parents=True, mode=0o700)
    manifest_body = fetch('manifests/' + digest)
    require('sha256:' + sha(manifest_body) == digest)
    manifest = json.loads(manifest_body)
    require(manifest['schemaVersion'] == 2 and isinstance(manifest['layers'], list))
    (blobs / digest[7:]).write_bytes(manifest_body)
    for descriptor in [manifest['config']] + manifest['layers']:
        item = descriptor.get('digest', '')
        require(re.fullmatch(r'sha256:[0-9a-f]{64}', item) is not None)
        data = fetch('blobs/' + item)
        require('sha256:' + sha(data) == item and len(data) == descriptor['size'])
        (blobs / item[7:]).write_bytes(data)
    (layout / 'oci-layout').write_bytes(encoded({'imageLayoutVersion': '1.0.0'}))
    (layout / 'index.json').write_bytes(encoded({'schemaVersion': 2, 'manifests': [{'mediaType': manifest['mediaType'], 'digest': digest, 'size': len(manifest_body)}]}))


def verify_buildinfo(text):
    lines = [line.strip().split('\t') for line in text.splitlines()]
    require(text.splitlines()[0].endswith(': ' + RELEASE['go_version']))
    require(['path', 'github.com/craftedsignal/ti-bot/cmd/notifier'] in lines)
    deps = {line[1]: line[2] for line in lines if len(line) >= 3 and line[0] == 'dep'}
    require(all(deps.get(module) == version for module, version in RELEASE['modules'].items()))
    builds = {line[1] for line in lines if len(line) == 2 and line[0] == 'build'}
    require({'vcs.revision=' + RELEASE['source_revision'], 'vcs.modified=false', 'CGO_ENABLED=0',
             'GOOS=linux', 'GOARCH=amd64', '-trimpath=true'} <= builds)


def verify_trivy(report, config_digest):
    require(report.get('SchemaVersion') == 2 and report.get('ArtifactType') == 'container_image')
    require(report.get('Trivy', {}).get('Version') == '0.77.0')
    require(report.get('Metadata', {}).get('ImageID') == config_digest)
    results = report.get('Results')
    require(isinstance(results, list) and results)
    found = False
    for result in results:
        require(isinstance(result, dict))
        for field in ('Vulnerabilities', 'Secrets', 'Misconfigurations'):
            findings = result.get(field, [])
            require(isinstance(findings, list) and not findings)
        if result.get('Class') == 'lang-pkgs' and result.get('Type') == 'gobinary' and result.get('Target') == RELEASE['binary_path']:
            packages = result.get('Packages')
            require(isinstance(packages, list) and len(packages) == 36)
            versions = {p['Name']: p['Version'] for p in packages}
            require(len(versions) == 36 and versions.get('stdlib') == 'v1.27.5')
            require(all(versions.get(name) == version for name, version in RELEASE['modules'].items()))
            found = True
    require(found)


def verify_govuln(values):
    require(isinstance(values, list) and values)
    configs = [v['config'] for v in values if isinstance(v, dict) and 'config' in v]
    sboms = [v['SBOM'] for v in values if isinstance(v, dict) and 'SBOM' in v]
    require(len(configs) == len(sboms) == 1)
    require(all(isinstance(v, dict) and len(v) == 1 and set(v) <= {'config', 'SBOM', 'progress', 'osv'} for v in values))
    config = configs[0]
    require(config.get('scanner_name') == 'govulncheck' and config.get('scanner_version') == 'v1.11.0'
            and config.get('scan_mode') == 'binary' and config.get('scan_level') == 'symbol')
    require(config.get('db') == GO_VULNDB)
    require(sboms[0].get('go_version') == RELEASE['go_version'] and sboms[0].get('modules'))


def checksum(item, digest):
    return any(c.get('algorithm') == 'SHA256' and c.get('checksumValue') == digest for c in item.get('checksums', []))


def verify_sbom(report):
    require(report.get('spdxVersion') == 'SPDX-2.3')
    require(isinstance(report.get('packages'), list) and len(report['packages']) == 37)
    versions = {p['name']: p.get('versionInfo') for p in report['packages']}
    require(len(versions) == 37 and all(versions.get(name) == version for name, version in RELEASE['modules'].items()))
    require(any(checksum(p, RELEASE['digest'][7:]) for p in report['packages']))
    require(isinstance(report.get('files'), list) and any(f.get('fileName', '').lstrip('/') == RELEASE['binary_path']
            and checksum(f, RELEASE['binary_sha256']) for f in report['files']))


def json_stream(text):
    values, decoder = [], json.JSONDecoder()
    while text.strip():
        value, end = decoder.raw_decode(text.lstrip())
        values.append(value); text = text.lstrip()[end:]
    return values


def fresh(timestamp, maximum_age):
    parsed = datetime.datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    age = (datetime.datetime.now(datetime.timezone.utc) - parsed).total_seconds()
    require(0 <= age < maximum_age)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=('fetch', 'inspect', 'reports'))
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    work = args.directory
    if args.operation == 'fetch':
        fetch_layout(work / 'old', RELEASE['previous_digest'])
        fetch_layout(work / 'new', RELEASE['digest'])
    elif args.operation == 'inspect':
        old_assets, old_config, _, _ = inspect(work / 'old', RELEASE['previous_digest'], False)
        assets, config, binary, config_digest = inspect(work / 'new', RELEASE['digest'], True)
        before, after = dict(old_config['config']), dict(config['config'])
        before.pop('Labels', None); after.pop('Labels', None)
        require(before == after and assets == old_assets)
        require(after.get('User') == '1000:1000' and after.get('Entrypoint') == ['/app/feed-notifier'])
        (work / 'feed-notifier').write_bytes(binary)
        result = subprocess.check_output(['go', 'version', '-m', str(work / 'feed-notifier')], stderr=subprocess.DEVNULL, text=True)
        verify_buildinfo(result)
        (work / 'identity.json').write_bytes(encoded({'digest': RELEASE['digest'], 'config': config_digest, 'binary': sha(binary)}))
    else:
        identity = json.loads((work / 'identity.json').read_text())
        require(identity['digest'] == RELEASE['digest'] and identity['binary'] == RELEASE['binary_sha256'])
        verify_trivy(json.loads((work / 'trivy.json').read_text()), identity['config'])
        values = json_stream((work / 'govulncheck.json').read_text()); verify_govuln(values)
        fresh(next(v['config']['db_last_modified'] for v in values if 'config' in v), GO_VULNDB_MAX_AGE)
        metadata = json.loads((work / 'trivy-cache/db/metadata.json').read_text())
        require(metadata['Version'] == 2)
        fresh(metadata['UpdatedAt'], 172800); fresh(metadata['DownloadedAt'], 3600)
        verify_sbom(json.loads((work / 'sbom.spdx.json').read_text()))
        (work / 'verified.json').write_bytes(encoded({'digest': RELEASE['digest'], 'binary': RELEASE['binary_sha256'],
              'verified_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'plan_sha256': sha(Path(os.environ['TF_PLAN_FILE']).read_bytes())}))
    print('Notifier artifact ' + args.operation + ' verification passed.')

if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error, tarfile.TarError, subprocess.SubprocessError):
        print('Notifier artifact gate failed; inspect confidential runner-local diagnostics. No identity fallback is permitted.', file=sys.stderr)
        sys.exit(1)
