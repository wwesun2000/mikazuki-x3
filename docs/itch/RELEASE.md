# itch.io release operations

The default release workflow syncs published GitHub Release assets to `wwesun2000/mikazuki-x3` after their distribution review. The existing Windows preview is a separate manual upload. [itch.io downloads](https://wwesun2000.itch.io/mikazuki-x3#download) · [GitHub Releases](https://github.com/wwesun2000/mikazuki-x3/releases)

| GitHub Release | Windows channel | Android channel |
| --- | --- | --- |
| Prerelease | `windows-beta` | `android-beta` |
| Stable | `windows` | `android` |

## Publish or rehearse a Release

1. Build and test both packages from the same commit. Attach `MikazukiX3-Windows.zip`, one `MikazukiX3-Android-…-universal.apk`, `SHA256SUMS.txt` and `build-provenance.json` to the GitHub Release before publishing it. The 0.1.5 Release includes an example of all four files. [Dual-platform build instructions](../PLAYER_BUILD.md) · [0.1.5 attachments](https://github.com/wwesun2000/mikazuki-x3/releases/tag/playback-0.1.5)
2. Publishing triggers `Route itch.io release`. Its notification job has no repository permissions. The downstream `Sync verified Windows and Android releases to itch.io` job runs the verification code from `main` in `itch-production`. It downloads only the four public attachments. It checks the tag commit against `main`, GitHub asset digests, both manifests, the Windows file list and executable hashes, and the Android package ID, version, ABI libraries and upgrade signer. Private compile inputs and the signing keystore stay with the build operator.
3. The worker validates the Windows launch manifest and runs a Butler dry-run on both payloads. Windows gets the unpacked portable game. Android gets a directory containing only the original signed APK so itch can serve that file directly. The account check reads the authenticated account and the published project's identity. [Butler single-file delivery](https://itch.io/docs/butler/single-files.html)
4. For an approved release, set `ITCH_REVIEWED_PROVENANCE_SHA256` in `itch-production` to the digest of its reviewed `build-provenance.json`, which identifies both packages. Set the existing `ITCH_RELEASE_REVIEWED` switch to `true` after completing the distribution review. A different pair of files needs its own review. A pending review is reported before any upload.
5. The worker serializes uploads, confirms each channel's version through the public itch API, and skips a channel already serving that version on retry. It only publishes the newest published Release in the selected stable or beta lane. If approval follows the GitHub Release event, dispatch `itch-publish.yml` on `main` with that tag and `mode=publish`. [Butler version lookup](https://itch.io/docs/butler/pushing.html)

To exercise notification, verification and the protected runner with zero uploads, run the following against an existing published Release. The downstream run records the tag, source commit, both asset hashes, channel names and review state in its summary.

```console
gh workflow run itch-release.yml --repo wwesun2000/mikazuki-x3 --ref main -f preview_tag=playback-0.1.5
```

### Distribution review for 0.1.5

The Windows ZIP includes the minimal FFmpeg 7.1 executable, matching LGPL 2.1-or-later source, build script, configure log and runtime notices. The Android APK includes LGPLv3, GPLv3 and NDK/LLVM notices. Its six third-party shared libraries for each ABI match the two archives pinned by `tools/android_media_setup.py`. The Android notices link to the FFmpeg source and the corresponding Android build project. [Android notices](../../port/platform/android/app/assets/THIRD-PARTY-NOTICES.txt) · [Pinned upstream build](https://github.com/tqk2811/FFmpegBuild/releases/tag/Release-Android-2026-08-06)

In both Android ABIs, the FFmpeg configuration records 19 enabled external-library options, including libopenh264, libopus and libvpx. Completion of the corresponding third-party notices and source review for this distribution still needs a maintainer record.

The publisher's announcement for this title covers gameplay videos. Its published fan-content title list omits this game. The project records examined contain no separate permission covering distribution of the port's game-derived data and translations on itch.io. The production review switch is `false` for the 0.1.5 rehearsal. Record the basis for distribution against the exact build provenance before enabling the public upload. [Publisher announcement](https://www.spike-chunsoft.co.jp/news/43622/) · [Fan-content guidelines](https://www.spike-chunsoft.co.jp/fancontent-guidelines/) · [itch.io publisher terms](https://itch.io/docs/legal/terms#4-publisher-content)

## Historical draft deployment (2026-11-14)

During the original staging check, itch project `5357914` was a draft. Environment
`itch-production` permits `main` and `v*`. The existing repository Secret
`BUTLER_API_KEY` is inherited by these jobs; its value was not retrieved.
Read-only credential run `43562718737` passed for `wwesun2000` and this draft.
The YouTube video, original promotional cover and bilingual usage page are saved.

Final uploaded file: `MikazukiX3-Windows-itch-preview-20261114.zip`, upload ID
`20508038`; SHA256 `f090322dc98ed7cb5bad00ef72e858dd0d92d528900663938289d6a7ad9ff1e5`.
Downloaded back from itch and matched byte-for-byte by SHA256. The checksum
file is also available; superseded 20261113 staging upload is hidden. Native
EXE launch, cold new-game scene, mouse menus, Japanese/Chinese/English switching
at the same wait and F12 screenshot were checked in a real window. The player
binary is `de7da4cad7baafe6995dd43d420e42ac6a8f6767669550915ad2f6ffe2a4f2b2`.
The historical formal player was not overwritten. These are smoke checks, not
full-route, itch Desktop App or updater/save-migration acceptance.

The procedure tested for that draft used `itch-draft-upload.yml`: upload the locally verified ZIP to
a **draft GitHub Release**, then dispatch on `main` with its numeric asset ID and
the SHA256 from the package audit. During staging, runs `43564729820` and
`43565003681` could not download the unpublished draft asset; the latter records
HTTP 403. The proposed `contents: write` token change was rejected by automatic
approval review and was not pushed. The job retains `contents: read`, performs
only GET requests for retrieval and does not persist checkout credentials.
The draft ZIP was uploaded through the website after those Butler runs failed.
The job is designed to
fetch that asset, verifies the exact 16-file allowlist, all per-file checksums,
decoder and source identity, and the pinned Butler binary. It verifies the itch
account/project is still unpublished before and after pushing `:windows`.
The draft-only workflow retains those visibility checks. Published Releases use the asset workflow above.

## Optional Windows source build

Dispatch `itch-release.yml` with an empty `preview_tag` for the original Windows source-build route. The repository setting `ITCH_TRIGGER=tag` selects that route for `v*` pushes and turns off automatic Release notification. The private compile-input URL and bundle digest for the optional source build are currently unconfigured.

The workflow builds the native player, not an emulator or a downloaded replacement EXE. Public source currently requires the private files listed with SHA256 fingerprints in `local-build-inputs.json`; a clean public clone alone cannot build. Do not upload the ISO or BIOS to CI, GitHub or itch. The private build bundle must contain only those generated inputs and the explicit runtime/legal files below. Their redistribution rights still need review; absence of ISO is not full copyright clearance.

The itch decoder is a separately built, minimal FFmpeg 7.1 LGPL 2.1-or-later executable,
not the historical Gyan GPL essentials binary. Run `43563580316` builds it from
checksum-pinned, unmodified FFmpeg source without GPL/nonfree/external codec libraries.
Its exact source archive, complete build script, configure log, DLL imports and
MinGW/GCC runtime notices ship in the ZIP. Eight original-disc samples (IPU,
Vorbis, MPEG elementary/program streams) match the historical decoder byte-for-byte.
This is sample equivalence, not full-game regression. The player's old decoder
identity remains accepted for existing installations; only the new identity is
eligible for the itch packager. Project noncommercial conditions do not restrict
third-party licenses. The project is source-available, not OSI-open-source under
its noncommercial policy. Original-game/translation rights are a separate issue.

## Protected configuration

The existing environment is `itch-production`. Keep its `main` and `v*` restrictions and the pinned Butler settings.

| Name | Kind | Value |
| --- | --- | --- |
| `BUTLER_API_KEY` | existing Actions secret | itch account verification and authorized Butler upload |
| `ITCH_INPUTS_URL` | environment secret | optional source build only, protected HTTPS download URL for reviewed inputs |
| `ITCH_INPUTS_SHA256` | variable | optional source build only, SHA-256 of the input ZIP |
| `ITCH_ZIG_SHA256` | variable | optional source build only, SHA-256 of the official Zig 0.15.2 Windows x86-64 ZIP |
| `ITCH_BUTLER_VERSION` | variable | exact stable version, e.g. digits.digits.digits; not LATEST |
| `ITCH_BUTLER_SHA256` | variable | independently checked SHA256 of that exact Windows AMD64 ZIP |
| `ITCH_RELEASE_REVIEWED` | variable | `true` only after the release-specific rights/license/input review |
| `ITCH_REVIEWED_PROVENANCE_SHA256` | variable | published-asset route, SHA-256 of the specific reviewed provenance file |
| `ITCH_TRIGGER` | repository variable | empty for dual-platform Release events, `tag` for the optional Windows source-build trigger |

Do not supply secrets through chat. Configure environment branch/tag restrictions so untrusted branches cannot access release credentials. Actions tokens have read-only repository permissions. No pull-request trigger is present. Manual dispatch is available for controlled retries; do not retry an already successful push without checking itch build history.

Protected ZIP layout: all `private_inputs` paths exactly as recorded in `local-build-inputs.json`, plus `runtime/ffmpeg.exe`, `legal/ffmpeg-7.1.tar.xz` and every legal text listed in `tools/package_itch.py::LEGAL_TEXTS`. No directory entries or extra files. The decoder and FFmpeg source are hash-pinned. License review remains a maintainer responsibility; checksums do not establish copyright permission.

The input loader verifies the entire ZIP hash, rejects extra/duplicate entries, and only writes exact reviewed paths. The existing build verifies each generated input. No runtime input bundle is retained as a public Actions artifact.

## Windows source-build steps

1. Start the optional source-build route by dispatch or by its configured `v*` tag trigger.
2. Download checksum-pinned compiler and butler; download and verify protected inputs.
3. Compile `KamaitachiX3.exe` and native `MikazukiX3.exe` on Windows.
4. `tools/package_itch.py` copies exactly three AMD64 executables, launch manifest, bilingual instructions, nine legal/build texts and the exact FFmpeg source archive, then adds SHA256SUMS (16 files total). It never copies a workspace recursively. ISO/BIN/IMG/BIOS, media, caches, credentials and saves are not eligible paths.
5. Generate per-file SHA256 checksums, ZIP digest and audit report; reopen and verify the ZIP.
6. Run `butler validate --platform windows --arch amd64`, retain only the ZIP/digest/audit as an Actions artifact, then push only `build/MikazukiX3-Windows`.

The official `.itch.toml` action uses `platform = "windows"`; no undocumented `arch` key is invented. AMD64 is enforced by PE machine checks and butler validation. Butler provides incremental downloads, not live patching a running game. Before updating, close the game and back up saves. Verify save preservation in the itch app before recommending automatic updates broadly.

## Local package command

```powershell
python -B tools/package_itch.py --player local/pc-core/player/KamaitachiX3.exe --launcher local/MikazukiX3.exe --decoder local/itch-inputs/runtime/ffmpeg.exe --legal local/itch-inputs/legal --output build/MikazukiX3-Windows
```

Use a new output path on retries; no recursive cleanup or overwrite of a live installation is performed. Never run `butler push .` or push the project root. Hash manifests improve integrity checking, not Defender reputation or signing status; never advise disabling antivirus.

## First-run behavior and acceptance

Existing player opens a bilingual ISO file picker, accepts an ISO passed through the EXE icon, remembers its path, and reads resources directly. The current implementation validates disc/resource structures and relevant SHA256 fingerprints; it does NOT provide a background whole-disc SHA1/MD5 progress UI. US/EU support and automatic full-disc extraction are not implemented and are not advertised. Further first-run UX changes need a separate native build and test, not fictional store claims.

Before public visibility: test picker cancellation, invalid/wrong-region image errors, a valid Japanese image, relaunch after moving the ISO, and launch via the itch Desktop App; verify read/save/language/filter functions and updater save preservation. Record actual results and binary hashes. This configuration has not itself demonstrated those live itch tests or a successful CI publish.

References: [manifest actions](https://itch.io/docs/itch/integrating/manifest-actions.html), [butler installation](https://itch.io/docs/butler/installing.html), [butler pushing](https://itch.io/docs/butler/pushing.html), [platform terms](https://itch.io/docs/legal/terms). Classification and disclaimers do not bypass rights requirements.
