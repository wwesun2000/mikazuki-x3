"""Stage the Windows and Android assets from one published GitHub Release."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import quote

from itch_verified_asset import stage as stage_windows
from verify_release_apk import verify_apk

REPO = 'wwesun2000/mikazuki-x3'
ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT/'build/itch-sync'
WINDOWS = 'MikazukiX3-Windows.zip'
SUMS = 'SHA256SUMS.txt'
PROVENANCE = 'build-provenance.json'
ANDROID_NAME = re.compile(r'MikazukiX3-Android-[a-zA-Z0-9._-]+-universal\.apk')


def api(path, *options):
    return subprocess.check_output(['gh', 'api', f'repos/{REPO}/{path}', *options], encoding='utf-8')


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def tag_commit(tag):
    obj = json.loads(api('git/ref/tags/' + quote(tag, safe='/')))['object']
    while obj['type'] == 'tag':
        obj = json.loads(api('git/tags/' + obj['sha']))['object']
    if obj['type'] != 'commit' or not re.fullmatch('[a-f0-9]{40}', obj['sha']):
        raise ValueError('Release tag must resolve to a commit')
    return obj['sha']


def release_assets(metadata, tag):
    if metadata['draft'] or not metadata['published_at'] or metadata['tag_name'] != tag:
        raise ValueError('Expected this tag to have a published Release')
    assets = metadata['assets']
    apks = [item['name'] for item in assets if ANDROID_NAME.fullmatch(item['name'])]
    if len(apks) != 1:
        raise ValueError('Expected exactly one universal Android APK')
    android = apks[0]
    wanted = {WINDOWS, android, SUMS, PROVENANCE}
    selected = [item for item in assets if item['name'] in wanted]
    if len(selected) != len(wanted) or {item['name'] for item in selected} != wanted:
        raise ValueError('Missing or duplicate Release attachment')
    hashes = {}
    for item in selected:
        limit = 256 * 1024**2 if item['name'] in (WINDOWS, android) else 1024**2
        if item['state'] != 'uploaded' or not 0 < item['size'] <= limit:
            raise ValueError('Incomplete or oversized Release attachment')
        if not re.fullmatch(r'sha256:[a-f0-9]{64}', item['digest'] or ''):
            raise ValueError('Missing GitHub asset digest')
        hashes[item['name']] = item['digest'][7:]
    return android, hashes


def verify_pair(downloads, hashes, android, commit):
    for name, expected in hashes.items():
        if sha256(downloads/name) != expected:
            raise ValueError('GitHub asset digest mismatch for ' + name)
    packages = {name: hashes[name] for name in (WINDOWS, android)}
    lines = (downloads/SUMS).read_text(encoding='utf-8').splitlines()
    if sorted(lines) != sorted(f'{digest}  {name}' for name, digest in packages.items()):
        raise ValueError('Release checksum manifest differs from the two packages')
    receipt = json.loads((downloads/PROVENANCE).read_bytes())
    if receipt['source_commit'] != commit or receipt['artifact_sha256'] != packages:
        raise ValueError('The two packages must match the tagged source commit and build provenance')
    return receipt


def prepare(tag, event_commit, work=WORK):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+/-]*', tag):
        raise ValueError('Invalid release tag')
    commit = tag_commit(tag)
    if event_commit and event_commit != commit:
        raise ValueError('Tag commit differs from the Release event')
    if api(f'compare/{commit}...main', '--jq', '.status').strip() not in ('ahead', 'identical'):
        raise ValueError('Release commit has not been integrated into main')
    metadata = json.loads(api('releases/tags/' + quote(tag, safe='')))
    android, hashes = release_assets(metadata, tag)
    downloads = work/'downloads'
    downloads.mkdir(parents=True, exist_ok=False)
    args = ['gh', 'release', 'download', tag, '--repo', REPO, '--dir', str(downloads)]
    for name in hashes:
        args.extend(['--pattern', name])
    subprocess.run(args, check=True)
    receipt = verify_pair(downloads, hashes, android, commit)

    windows_dir = work/'windows'
    stage_windows(downloads/WINDOWS, hashes[WINDOWS], windows_dir)
    for path, key in [('MikazukiX3.exe', 'launcher_sha256'), ('local/pc-core/player/KamaitachiX3.exe', 'player_sha256')]:
        if sha256(windows_dir/path) != receipt['windows'][key]:
            raise ValueError('Windows executable differs from provenance: ' + path)
    if (windows_dir/'.itch.toml').read_bytes() != (ROOT/'distribution/itch/.itch.toml').read_bytes():
        raise ValueError('Unexpected itch launch manifest')

    build_tools = Path(os.environ['ANDROID_HOME'])/'build-tools/35.0.0'
    java = Path(os.environ['JAVA_HOME'])/'bin/java.exe'
    verify_apk(downloads/android, receipt['android'], java, build_tools)
    android_dir = work/'android'
    android_dir.mkdir()
    # A one-file directory keeps the APK as a signed file in Butler's upload.
    (downloads/android).rename(android_dir/android)
    lane = '-beta' if metadata['prerelease'] else ''
    plan = {'tag': tag, 'commit': commit, 'release_id': metadata['id'], 'prerelease': metadata['prerelease'],
            'provenance': hashes[PROVENANCE], 'asset_sha256': hashes,
            'version': f'{tag}-{hashes[PROVENANCE][:12]}',
            'channels': {'windows': 'windows' + lane, 'android': 'android' + lane}}
    (work/'plan.json').write_text(json.dumps(plan, indent=2), encoding='utf-8')
    summary = (f"Release {tag} at {commit}\n\n"
               f"| Package | SHA-256 | itch channel |\n| --- | --- | --- |\n"
               f"| {WINDOWS} | {hashes[WINDOWS]} | windows{lane} |\n"
               f"| {android} | {hashes[android]} | android{lane} |\n\n"
               f"Build provenance SHA-256: {hashes[PROVENANCE]}\n")
    print(summary)
    if summary_path := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary_path, 'a', encoding='utf-8') as stream:
            stream.write(summary)


if __name__ == '__main__':
    prepare(os.environ['RELEASE_TAG'], os.environ.get('EVENT_COMMIT'))
