# Windows and Android test releases

Build both packages from one clean checkout. The **Windows and Android player components** workflow records the Git revision and object hashes in each artifact. It uses read-only repository access and GitHub-hosted Windows runners.

| Artifact | Contents |
| --- | --- |
| `windows-public` | Zig 0.15.2 x64 launcher, public objects, object manifest |
| `android-public` | NDK r28c objects for arm64-v8a and x86_64, unsigned Java/resources shell, revision and SHA-256 manifests |

## Finish a release on the local build host

Download both artifacts from the same successful run. Run the commands below from its exact commit. Set `$inputs` to the private input tree, `$zig` to Zig 0.15.2 and `$keystore` to the existing Android test key. The 61 paths and digests are in [local-build-inputs.json](../local-build-inputs.json).

```powershell
gh run download $run --name windows-public --dir build/windows-public
gh run download $run --name android-public --dir build/android-public
python tools/build_public_player.py --inputs $inputs --zig $zig --public-objects build/windows-public
foreach ($abi in 'arm64-v8a','x86_64') {
    python tools/build_android.py --abi $abi --inputs $inputs --public-objects "build/android-public/$abi"
}
python tools/package_android.py --abi universal --shell-input build/android-public/shell --keystore $keystore
```

The Android tools use the project-local SDK, NDK, JDK and FFmpeg installation under `local/dependencies/android`. Set `MIKAZUKI_ANDROID_DEPS` to reuse that installation from another checkout. Supply the signing password interactively or via the local process environment variable `MIKAZUKI_STORE_PASS`. The packager checks the existing test certificate before replacing the release APK.

Use the CI launcher and the newly linked player with `tools/package_itch.py` to assemble the Windows ZIP with the reviewed decoder and license files. This local packaging command also checks the AMD64 executables and the ZIP file list. [Decoder and legal inputs](itch/RELEASE.md)

Stage the finished APK and ZIP on a draft GitHub release targeting the build revision. Download the draft assets, check their SHA-256 values, run the Windows launcher with an original disc and install the Android APK over the previous release. Record the Actions run, revision, hashes and device coverage in the release notes before publishing the prerelease.
