# Mikazuki X3

**中文** · 《镰鼬之夜×3 三日月岛事件的真相》Windows 与 Android 非官方原生移植。请自备日版 PS2 原盘镜像（SLPM-66452）。两个平台都从镜像读取原画面和日语原声，文字可切换日文、简体中文或英文。

**English** · An unofficial native Windows and Android port of *Kamaitachi no Yoru ×3: Mikazuki-jima Jiken no Shinsō*. Select your own Japanese PS2 disc image to play with the original art and voices and Japanese, Chinese or English text.

**日本語** · 『かまいたちの夜×3 三日月島事件の真相』の非公式 Windows・Android 移植です。ご自身で用意した日本版のディスクイメージを選択してください。原作の音声・画像を使用し、表示言語を日本語・中国語・英語から選べます。

## 下载与安装 · Downloads

在最新测试版的 **Assets** 中下载对应平台的文件。每个版本附有更新说明和 SHA-256 校验值。[GitHub Releases](https://github.com/wwesun2000/mikazuki-x3/releases)

0.1.5 的 Windows 和 Android 测试包均可从 GitHub 下载。itch.io 目前提供此前的 Windows 预览版。GitHub 发布新版时会自动校验双平台附件，分发审核通过后推送到 itch.io 对应的正式或测试渠道。[itch.io 下载页](https://wwesun2000.itch.io/mikazuki-x3#download) · [发布与审核流程](docs/itch/RELEASE.md)

| 平台 | 下载文件 | 开始游玩与更新 |
| --- | --- | --- |
| Windows x64 | `MikazukiX3-Windows.zip` | 完整解压，启动 `MikazukiX3.exe`，选择 ISO。换目录升级时，复制旧版整个 `local/pc-core/player/saves/` 文件夹。 |
| Android 8.0+（arm64-v8a / x86_64） | 文件名以 `-universal.apk` 结尾 | 在旧版上直接安装即可保留应用数据。首次启动通过系统文件选择器打开 ISO。[触屏、存档与截图](docs/ANDROID_TEST.md) |

Packages contain no ISO, BIOS or personal save data. Android has been checked in an emulator, including ARM64 execution under translation; physical iQOO Z9 Turbo, other devices and 16KB-page execution still need real-device feedback. Static 16KB ELF alignment checks alone are not a claim of device validation.

For Windows, extract the entire ZIP and run `MikazukiX3.exe`. On Android, install the universal APK over your existing test version. Windows は ZIP を展開して EXE を実行し、Android は既存のテスト版に APK を上書きインストールしてください。

## What you can build

The release workflow builds the Windows launcher, Windows and Android public objects, and the Android Java/resources shell. The release operator uses the same commit and verified local inputs for the remaining native compilation, links, packaging and signing. [Dual-platform build instructions](docs/PLAYER_BUILD.md) · [itch.io release operations](docs/itch/RELEASE.md)

This repository contains the host runtime and game logic, the Windows and Android UIs, ISO and FAD tools, generators, Ghidra scripts and tests. Run the Python disc tools with Python 3.13. Their isolated tests create small synthetic fixtures.

```console
python -B -m unittest discover -s tests -p test_iso9660.py
python -B -m unittest discover -s tests -p test_fad.py
python tools/iso9660.py --help
```

The Windows build additionally needs the local inputs listed by path and SHA-256 in [local-build-inputs.json](local-build-inputs.json). These include generated C++ headers, resource catalogues and the compiled localization tables. The research generators have prerequisites such as local PS2Recomp/Ghidra exports and reviewed text inputs. A retail disc alone does not currently reproduce the edited Chinese and English tables. A fresh clone therefore cannot yet build the complete trilingual player from an ISO alone.

To use an existing compatible local input tree, point the build helper to its root and your own Zig 0.15.2 installation. It validates the inputs, builds in a private directory and installs the executable under `local/pc-core/player/`. The public window source omits the internal story-fixture verification commands.

```console
python tools/build_public_player.py --inputs "<local input tree>" --check-only
python tools/build_public_player.py --inputs "<local input tree>" --zig "<path to zig.exe>"
```

At runtime, place your locally obtained `ffmpeg-win-x86_64-v7.1.exe` under `local/dependencies/imageio_ffmpeg/binaries/`. Run `Play-PC.cmd` and select your own ISO. Back up the complete `local/pc-core/player/saves/` folder to preserve both session and card records.

## Scope and contributions

This project is for technical exchange and noncommercial use. Game rights belong to their respective holders. Third-party tools retain their own licenses. The public tree carries project source and tooling; prebuilt players are Release attachments. Full game scripts, translation manuscripts, disc images, BIOS and personal saves are not published as repository files. Some technical documents reference evidence generated only in a private working tree. The Android build shares the existing local generated-input requirements described above; public source alone does not regenerate the reviewed translation tables.

**wwesun2000** initiated the project, set its direction and provided playtesting feedback. **OpenAI Codex** worked on reverse engineering, native implementation, Chinese translation and verification. **Claude** contributed technical consultation and English translation. **Gemini** contributed Chinese copyediting and proofreading.
