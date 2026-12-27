# SamsungA51Exynos-iOS

Experimental native port of **HakiOS (iOS 16.5 / XNU `8796.121.2`)** to the **Samsung Galaxy A51 (`SM-A515F` / `SM-A515F/DS`, Exynos 9611, Arm Mali-G72 MP3)**. Built on top of [`AnkitChoudhary-1/Hakios-Galaxy-A515F`](https://github.com/AnkitChoudhary-1/Hakios-Galaxy-A515F) and upstream HakiOS, Mu-Silicium UEFI, and `xnuloader`.

> **Releases:** Prebuilt open-source ARM64 XNU kernel (`hakios-kernel`), placeholder UEFI `loader.efi`, and `SHA256SUMS` are published under [**GitHub Releases**](https://github.com/sudo-apt-update-user/SamsungA51Exynos-iOS/releases) (never committed to `main`; Apple IPSW/rootfs and Samsung vendor firmware blobs are never distributed).

## Milestones 1–3 Improvements (Host, ASan/UBSan & QEMU Verified)

- **Milestone 1 — Mali-G72 MP3 GPU & Lock Contention ([`hakios.a51gpu.c`](platform/devices/a51/drivers/gpu/hakios.a51gpu.c), [`hakios.mali.cpp`](platform/devices/a51/drivers/gpu/hakios.mali.cpp)):**
  - Fixed `AS_LOCKADDR` region alignment in `as_flush()` (`mali_lock_region()`) so `va` is masked to `1 << width` before encoding `width - 1`.
  - Batched PTE cache-line cleans (`dc civac` once per 64-byte line instead of per 8-byte PTE) in `hakios_mali_map()` / `hakios_mali_unmap()`.
  - Dispatched the next queued GPU job before waking userland waiters, moved 30 s status logging after IRQ/job servicing, and elevated `mali_worker` priority to `92` (`BASEPRI_PREEMPT`).
  - Eliminated triple `copyin()` of `bo_handles` in `HakiosMaliUserClient::submit()`, moved `flush_dcache64()` batches, `createBO()` allocations/mappings, and `kDrmGemClose` / `clientClose()` fence waits outside global `gMaliLock`, and fixed `0xFFFFFFFF` fence wrap-around on queue-full wait.
- **Milestone 2 — Samsung WLBT Wi-Fi & WPA2 Reliability ([`hakios.a51wifi.c`](platform/devices/a51/drivers/wifi/hakios.a51wifi.c), [`hakios.a51wpa.c`](platform/devices/a51/drivers/wifi/hakios.a51wpa.c)):**
  - Added **IEEE 802.11i Group Key Handshake (G1 → G2)** with replay protection, silent discard on invalid MIC, and automatic rotated GTK installation so periodic router GTK rekeying does not drop Wi-Fi.
  - Added support for **2.4 GHz mixed WPA/WPA2 APs** using TKIP group cipher (`00-0f-ac-02`) + CCMP pairwise (`00-0f-ac-04`) with dynamic RSN IE construction.
  - Added opt-in active scan (`a51wifi_active_scan=1`) carrying standard 802.11 Probe Request IEs (`SSID`, `Supported Rates`, `Extended Supported Rates`) with passive DFS/ch 12–13 protection and automatic fallback to passive scan.
  - Recreated station VIF cleanly after failed association attempts and fixed a C11 `memcpy(dst, NULL, 0)` UB in `hakios.a51wpa.c`.
- **Milestone 3 — Exynos 9611 DSIM0 Native OLED Brightness ([`MiniIOMobileFramebuffer.cpp`](platform/xnu/files/iokit/Kernel/MiniIOMobileFramebuffer.cpp)):**
  - Waited for both header and payload FIFO drain (`DSIM_FIFO_PH_EMPTY | DSIM_FIFO_PL_EMPTY`) on DCS `0x51` long writes.
  - Guarded `DSIM0_PHYS` (`0x148E0000`) MMIO mapping on `fDecon != 0` so non-Exynos / QEMU boots never touch DSIM0 registers.
  - Added read-only `kern.hakios.fb_bl_status` telemetry sysctl and synced `gBLPct` with `AppleARMBacklight`.

## Verification Scope

| Check | Status | Scope |
| --- | --- | --- |
| ARM64 XNU `8796.121.2` kernel build (`platform/hakios-kernel`) | **Passed** | Host cross-compile & link (`make-kernel.sh --judge` clean). |
| `python3 scripts/test-a51-milestones.py` | **Passed** | Host ASan + UBSan tests for `mali_lock_region`, WPA2 4-way + TKIP GTK + G1→G2 rekey, RSN/active-scan IEs, and DSIM brightness curve. |
| `python3 scripts/public-smoke.py` | **Passed** | Host syntax, 36 boot-format parser tests, 74 UFS & 42 input ASan/UBSan protocol cases. |
| QEMU (`GICv2`, `cortex-a53`, `fb_bl=2`) | **Passed** | Boots rebuilt `hakios-kernel` to Darwin PID 1 / uid 0 (`hello`). |
| Physical `SM-A515F/DS` hardware test | **Pending** | Requires local iOS 16.5 IPSW/rootfs packaging & TWRP flash with full `boot` backup. |

## Status on the phone (inherited baseline + pending verification)

| Feature | Status | Notes |
| --- | --- | --- |
| Boot, display, and touch | Working in tested baseline | Recovery images boot to SpringBoard with display and touchscreen navigation. |
| Home Screen & built-in speaker | Working in tested baseline | Wallpaper, icons, dock, and speaker playback (`a51audio=4`) confirmed upstream. |
| UFS storage | Working in tested baseline | Boots from UFS-backed APFS; diagnostic archives readable from recovery. |
| GPU rendering and composition | Improved (host-verified) | Mali-G72 Panfrost runs `backboardd`; Milestone 1 lock/MMU/scheduler fixes await on-device profiling. |
| Wi-Fi | Improved (host-verified) | Milestone 2 adds GTK rekeying, 2.4 GHz TKIP-group RSN, VIF reset, and opt-in active scan; awaits on-device validation. |
| Brightness | Improved (host-verified) | Exynos 9611 DSIM0 DCS `0x51`/`0x53` (`fb_bl=2`) hardened & guarded; awaits on-device validation. |
| Microphone, wired audio, Bluetooth | Pending | Not yet implemented/verified on A51 hardware. |
| Cellular, cameras, fingerprint, NFC, Apple SEP services | Out of scope | App Store, iCloud, Apple ID, Face/Touch ID, modem, camera, and NFC are unsupported on non-Apple hardware. |

## Build and source layout

Rebuilding uses a Linux or WSL environment, the pinned XNU toolchain, and locally supplied iOS 16.5 SDK/runtime and A51 firmware. [Public build guide](docs/PUBLIC-BUILD.md) | [Dependency pins](manifests/current-sources.json)

- A51 drivers and board configuration: [Device sources](platform/devices/a51)
- Darwin boot and iOS userland integration: [Loader](platform/xnuloader) | [Userland](platform/userland)
- Host tests & validation: [`scripts/test-a51-milestones.py`](scripts/test-a51-milestones.py) | [`scripts/public-smoke.py`](scripts/public-smoke.py) | [Roadmap](docs/ROADMAP.md)

## Licenses

See the license and attribution files for the terms that apply to each component. [License](LICENSE) | [Notices](NOTICE) | [Third-party licenses](THIRD_PARTY_LICENSES.md)
