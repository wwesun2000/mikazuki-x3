"""Regression tests for Release attachment selection and two-channel publication."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import itch_channels as channels
import itch_release as release


class ReleaseTests(unittest.TestCase):
    tag = 'playback-0.1.5'
    apk = 'MikazukiX3-Android-0.1.5-test-universal.apk'
    commit = 'a' * 40

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.downloads = Path(self.folder.name)
        packages = {}
        for name in (release.WINDOWS, self.apk):
            path = self.downloads/name
            path.write_bytes(name.encode())
            packages[name] = release.sha256(path)
        (self.downloads/release.SUMS).write_text(''.join(f'{h}  {n}\n' for n, h in packages.items()))
        (self.downloads/release.PROVENANCE).write_text(json.dumps({'source_commit': self.commit, 'artifact_sha256': packages}))
        self.hashes = {p.name: release.sha256(p) for p in self.downloads.iterdir()}
        self.metadata = {
            'id': 2, 'tag_name': self.tag, 'published_at': '2026-12-01', 'draft': False, 'prerelease': True,
            'assets': [{'name': n, 'digest': 'sha256:' + h, 'state': 'uploaded', 'size': 42} for n, h in self.hashes.items()],
        }
        self.plan = {'release_id': 2, 'tag': self.tag, 'commit': self.commit, 'prerelease': True,
                     'asset_sha256': self.hashes, 'provenance': self.hashes[release.PROVENANCE],
                     'version': self.tag + '-test', 'channels': {'windows': 'windows-beta', 'android': 'android-beta'}}

    def test_published_assets_must_identify_one_pair(self):
        for beta in (True, False):
            self.metadata['prerelease'] = beta
            self.assertEqual(release.release_assets(self.metadata, self.tag), (self.apk, self.hashes))
        self.metadata['draft'] = True
        with self.assertRaisesRegex(ValueError, 'published'):
            release.release_assets(self.metadata, self.tag)
        self.metadata['draft'] = False
        apk = next(item for item in self.metadata['assets'] if item['name'] == self.apk)
        self.metadata['assets'].remove(apk)
        for count in (0, 2):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, 'exactly one'):
                release.release_assets({**self.metadata, 'assets': self.metadata['assets'] + [apk] * count}, self.tag)

    def test_source_hashes_and_manifest_bind_both_packages(self):
        checked = (self.downloads, self.hashes, self.apk)
        release.verify_pair(*checked, self.commit)
        with self.assertRaisesRegex(ValueError, 'tagged source'):
            release.verify_pair(*checked, 'b' * 40)
        (self.downloads/release.SUMS).write_text(self.hashes[self.apk] + '  ' + self.apk)
        self.hashes[release.SUMS] = release.sha256(self.downloads/release.SUMS)
        with self.assertRaisesRegex(ValueError, 'checksum manifest'):
            release.verify_pair(*checked, self.commit)
        (self.downloads/self.apk).write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            release.verify_pair(*checked, self.commit)

    def test_pending_or_other_release_review_prevents_any_push(self):
        for toggle, digest in [('false', self.plan['provenance']), ('true', '0' * 64)]:
            with self.subTest(toggle=toggle), patch.dict(os.environ, ITCH_RELEASE_REVIEWED=toggle,
                    ITCH_REVIEWED_PROVENANCE_SHA256=digest), patch('subprocess.run') as run:
                with self.assertRaises(ValueError):
                    channels.publish('butler', self.plan)
                run.assert_not_called()

    def test_promotion_and_newer_release_do_not_overwrite_channels(self):
        with patch.object(channels, 'tag_commit', return_value=self.commit):
            with patch.object(channels, 'api', return_value=json.dumps({**self.metadata, 'prerelease': False})):
                with self.assertRaisesRegex(ValueError, 'changed after verification'):
                    channels.check_current(self.plan, publishing=True)
            pages = [[self.metadata], [{**self.metadata, 'published_at': '2026-12-02', 'id': 3}]]
            with patch.object(channels, 'api', side_effect=[json.dumps(self.metadata), json.dumps(pages)]):
                with self.assertRaisesRegex(ValueError, 'newer published'):
                    channels.check_current(self.plan, publishing=True)

    def test_retry_after_windows_succeeded_only_pushes_android(self):
        version = self.plan['version']
        with patch.dict(os.environ, ITCH_RELEASE_REVIEWED='true', ITCH_REVIEWED_PROVENANCE_SHA256=self.plan['provenance']), \
                patch.object(channels, 'latest_version', side_effect=[version, None, version]), \
                patch.object(channels, 'report'), patch('subprocess.run') as run:
            channels.publish('butler', self.plan)
            run.assert_called_once_with(['butler', 'push', release.WORK/'android',
                                         release.REPO + ':android-beta', '--userversion', version], check=True)


if __name__ == '__main__':
    unittest.main()
