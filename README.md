# BluDroid

BluDroid is a standalone Android app that runs
[Darkatek7/ps5-blu-point-autoloader](https://github.com/Darkatek7/ps5-blu-point-autoloader)
from a rooted phone on the same Layer-2 network as the PS5.

The APK includes its own Python runtime. **No Termux installation or PC is required.**

| Android | Architecture | APK size | First-launch storage |
| --- | --- | --- | --- |
| 8.0 or later | `arm64-v8a` | ~16 MB (debug) | ~50 MB for the runtime |

<details>
<summary>Runtime and update details</summary>

- Bundles an **aarch64 Python 3.14 runtime** (Termux packages) and the
  official `ps5-blu-point` exploit tree from upstream `main`
  (`37be0d7e`, including the merged PR #4 / PR #7 4.00–6.50 fixes and 6.50
  `node_mutex` offset), extracted into app storage on first launch.
- Runs `blu_autoload.py` as root via `/system/bin/su -c`, passing
  `--target-ip`, `--firmware`, and optionally `--loop` / `-v`.
- Auto-stops after `*** done: all payloads pushed ***` (or when the process
  exits).
- In-app GitHub updater fetches the repository tarball from
  `codeload.github.com`, validates it, and applies the bundled compatibility
  overlay / offset patch only when the target branch or fork lacks the fixes.

</details>

## Compatibility and requirements

- **Android 8.0+** (`minSdk 26`, `targetSdk 36`).
- **arm64-v8a only** — the bundled Python runtime is aarch64. 32-bit (armeabi-v7a)
  and x86/x86_64 devices are not supported.
- **Root**: Magisk, KernelSU, or APatch, invoked through `/system/bin/su -c`.
  - **Magisk**: normal built-in superuser prompt on first run.
  - **KernelSU**: no built-in prompt by design. Open KernelSU Manager → search
    `BluDroid` → enable the **Superuser** toggle in the app profile
    (this makes `/system/bin/su` work).
- **Network**: phone and PS5 on the same LAN/L2 segment (Wi-Fi or USB-C
  Ethernet). Turn **DHCPv6 off** on your router. Root is required for raw
  ICMPv6 sockets and binding UDP port 547.
- The Wi-Fi/LAN interface is auto-detected and editable (e.g. `wlan0`).
- **Tested console** — PS5 Fat running firmware 6.50.
- **Tested phone** — POCO F9 Ultra (Android 16, arm64, KernelSU 3.3.1 LKM).
  Other arm64 rooted Android 8+ phones should work but are untested.

## App settings

BluDroid saves changes automatically in `SharedPreferences` under `config` and restores them on launch.

| Option | Default | Notes |
| --- | --- | --- |
| Repository | `Darkatek7/ps5-blu-point-autoloader` | GitHub `owner/repo` for the updater |
| Branch / tag / commit | `main` | Any branch, tag, or commit hash |
| PS5 IPv4 address | `192.168.0.175` | Target PS5 on the LAN |
| Interface | auto-detected LAN interface (`wlan0`) | Facing the PS5 |
| Firmware | **`13.60`** | Clickable dropdown populated from `assets/firmwares.txt` |
| Loop until success (`--loop`) | on | Repeats until payloads are pushed |
| Verbose (`-v`) | off | Extra exploit output |

### Firmware support

The firmware selector is a clickable dropdown populated from
`app/src/main/assets/firmwares.txt`: full support for **2.00–13.60**, plus
**14.00** (DHCPv6-only). The default selection is **13.60**.

### In-app updater

- **Update exploit** downloads the codeload tarball (`refs/heads/<ref>`, with
  fallback to `refs/tags/<ref>` and raw commit refs), extracts it into app
  storage, and validates the expected files (`blu_autoload.py`,
  `ps5-blu-point/exploit.py`, `offsets.py`, `chains/relapse_offsets.py`).
- Official upstream `main` now includes the 4.00–6.50 fixes (PR #4), the 6.x
  `node_mutex` fix (PR #7), `--kaslr-settle-us` / `--payload-delay`, and
  `--list-firmware`, so updating to `Darkatek7/ps5-blu-point-autoloader@main`
  applies no compatibility patch.
- For older or custom forks: if the downloaded `blu_autoload.py` lacks
  `--kaslr-settle-us` / `--payload-delay`, the `compat/` overlay
  (`compat/blu_autoload.py` and the fixed Python files) is applied
  automatically.
- If `chains/relapse_offsets.py` still has `node_mutex=0x00CF7290`, it is
  patched to `0x1A7F478` (6.x `node_mutex` fix); this is a no-op on current
  upstream `main`.
- The 6.50 `node_mutex` offset is verified with the bundled Python runtime
  (falling back gracefully when Python checks are unavailable).
- **Restore bundled** re-extracts `seed.bin` and returns to the shipped
  official upstream tree.
- The updater updates **exploit files only**, not the APK itself.

## Build and install

Current APK is **debug-signed**. For a public release, create/configure a
release keystore and signing config (e.g. `signingConfigs.release` in
`app/build.gradle.kts`).

```bash
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

### Build environment

| Component | Configuration |
| --- | --- |
| Gradle | 9.6.0 via the [wrapper](gradle/wrapper/gradle-wrapper.properties) |
| Android Gradle Plugin | 9.5.3 |
| JDK | 21 via `org.gradle.java.home` in `gradle.properties` |
| Java | Source and target compatibility 17 |
| Android SDK | Local path in `local.properties` (`sdk.dir`) |
| AndroidX | Disabled (`android.useAndroidX=false`) |
| Binary assets | Stored uncompressed (`noCompress += listOf("bin")`) |

### Bundled assets

The [assets directory](app/src/main/assets/) accounts for about 15 MB of the debug APK.

- `runtime.bin` (~14 MB) — gzipped tar of the Termux `python` aarch64 runtime
  (`usr/`).
- `seed.bin` (~1.4 MB) — gzipped tar of the official upstream `main` tree at
  commit
  [`37be0d7e99408bc5031e41d605b0dd3111d5fcf5`](https://github.com/Darkatek7/ps5-blu-point-autoloader/commit/37be0d7e99408bc5031e41d605b0dd3111d5fcf5)
  (2026-12-27), including `THIRD_PARTY_NOTICES.md`, `CONFIRMED_FIRMWARES.md`,
  tests and scripts, unpacked at the archive root.
- `compat/blu_autoload.py` — fallback overlay (with the matching fixed Python
  files) for older/custom forks that still lack the 4.00–6.50 fixes.
- `firmwares.txt` — firmware dropdown list (2.00–13.60 full support, 14.00
  DHCPv6-only).

## License / Credits

The BluDroid / PS5 Blu Autoloader **app code** (Java sources, resources, build
scripts and original scripts in this repository) is licensed under the
[MIT License](LICENSE) — Copyright (c) 2026 Eduard (edikiuspy). You may use,
modify and redistribute it freely, provided the copyright and permission
notice are included.

Bundled third-party components are **not** covered by the app's MIT license;
they remain under their respective licenses:

BluDroid bundles third-party exploit code and binaries from
[Darkatek7/ps5-blu-point-autoloader](https://github.com/Darkatek7/ps5-blu-point-autoloader)
(no single root license; it includes GPL-3.0 components such as
`autoloader.elf` from [itsPLK/ps5-unified-autoloader](https://github.com/itsPLK/ps5-unified-autoloader)
and `wobkot-elfldr.elf`, MIT `wobkot-kexp.bin` from
[ufm42/kexp](https://github.com/ufm42/kexp), and the
[Gl0ttis/ps5-blu-point](https://github.com/Gl0ttis/ps5-blu-point) chain), plus a
Termux aarch64 Python 3.14 runtime (Python PSF, OpenSSL Apache-2.0, Readline and
GDBM GPL-3.0, and other permissive libraries).

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full attribution,
license details, source links for copyleft components, and upstream notices;
copies of the GPL-3.0 and Apache-2.0 texts are in [licenses/](licenses/).

## Usage notes

1. Connect the phone to the same LAN as the PS5, with router DHCPv6 disabled.
2. Open the app (first launch prepares the Python runtime, ~50 MB in app
   storage) and confirm/edit interface, PS5 IP, firmware, loop, and verbose.
3. Tap **Run exploit** and grant root when prompted (Magisk prompt or KernelSU
   per-app Superuser toggle). Root/interface access is validated before launch.
4. On the PS5: sign in, wait for the home screen, then run
   **Test Internet Connection** to trigger the DHCPv6 exploit path.
5. The app auto-stops after payloads are pushed. Use **Stop** to cancel a
   running loop, and **Update exploit** / **Restore bundled** to manage the
   exploit tree.
