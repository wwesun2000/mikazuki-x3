"""Preview or update itch channels using the verified Release staging directories."""
import argparse
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from urllib.parse import quote

from itch_release import REPO, WORK, api, release_assets, tag_commit


def report(message):
    print(message, flush=True)
    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary, 'a', encoding='utf-8') as stream:
            stream.write(message + '\n\n')


def latest_version(channel):
    url = 'https://api.itch.io/wharf/latest?game_id=5357914&channel_name=' + channel
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return json.load(response).get('latest')
    except urllib.error.HTTPError as error:
        if error.code == 404 and json.load(error).get('errors') == ['invalid channel']:
            return None
        raise


def check_review(plan):
    if os.environ.get('ITCH_RELEASE_REVIEWED') != 'true':
        raise ValueError('itch-production release review is pending')
    if os.environ.get('ITCH_REVIEWED_PROVENANCE_SHA256') != plan['provenance']:
        raise ValueError('The production review does not identify this pair of Release assets')


def check_current(plan, publishing):
    tag = plan['tag']
    metadata = json.loads(api('releases/tags/' + quote(tag, safe='')))
    _, hashes = release_assets(metadata, tag)
    if (tag_commit(tag) != plan['commit'] or metadata['id'] != plan['release_id'] or
            metadata['prerelease'] != plan['prerelease'] or hashes != plan['asset_sha256']):
        raise ValueError('Release changed after verification. Start a new run.')
    if not publishing:
        return
    # GitHub lists releases in creation order. Compare publication dates across all pages.
    pages = json.loads(api('releases?per_page=100', '--paginate', '--slurp'))
    lane = ((item['published_at'], item['id']) for page in pages for item in page
            if not item['draft'] and item['prerelease'] == plan['prerelease'])
    if max(lane, default=(None, None))[1] != plan['release_id']:
        raise ValueError('A newer published Release already occupies this stable/beta lane')


def preview(butler, plan):
    subprocess.run([butler, 'validate', '--platform', 'windows', '--arch', 'amd64', WORK/'windows'], check=True)
    for platform, channel in plan['channels'].items():
        subprocess.run([butler, 'push', '--dry-run', WORK/platform, REPO + ':' + channel,
                        '--userversion', plan['version']], check=True)
        previous = latest_version(channel)
        print(f'{channel} currently reports {previous!r}')
    report('Both payloads passed Butler dry-run. Uploads performed: 0.')


def publish(butler, plan):
    check_review(plan)
    for platform, channel in plan['channels'].items():
        if latest_version(channel) == plan['version']:
            report(f'{channel} already serves {plan["version"]}.')
            continue
        subprocess.run([butler, 'push', WORK/platform, REPO + ':' + channel,
                        '--userversion', plan['version']], check=True)
        deadline = time.monotonic() + 180
        while latest_version(channel) != plan['version']:
            if time.monotonic() >= deadline:
                raise TimeoutError('Version not yet confirmed on ' + channel + '. Check the itch build before retrying.')
            time.sleep(5)
        report(f'Confirmed {channel} now serves {plan["version"]}.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('preview', 'check', 'publish'))
    command = parser.parse_args().command
    plan = json.loads((WORK/'plan.json').read_bytes())
    butler = WORK/'butler/butler.exe'
    if command == 'preview':
        preview(butler, plan)
    elif command == 'check':
        check_current(plan, os.environ['MODE'] == 'publish')
        try:
            check_review(plan)
        except ValueError as error:
            report(f'Publication held. {error}.')
            if os.environ['MODE'] == 'publish':
                raise SystemExit(str(error)) from None
        else:
            report('Production review matches this pair of assets.')
    else:
        publish(butler, plan)
