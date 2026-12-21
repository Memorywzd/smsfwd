# smsfwd

Standalone in-dongle SMS forwarding daemon for ZTE ZX297520V3 4G USB dongles (ARMv7l soft-float, Linux 3.4.110-rt140, 24 MB RAM / 16 MB SPI-NOR).

`smsfwd` runs directly inside the USB dongle on a standalone 5V charger, disables the AP broadcast safely via the `hostapd` control socket while keeping `hostapd` alive (avoiding the factory reboot watchdog), connects the SSV6020C STA interface (`wlan0-vxd`) to 2.4 GHz Wi-Fi with a pure static IPv4 configuration (no `udhcpc`), polls local `goahead` (`127.0.0.1:80`) for incoming SMS with multi-part concatenation debouncing, and forwards messages independently to Telegram Bot API and/or QQ OneBot over BearSSL TLS 1.2 with strict X.509 verification.

## Engineering Design & Module Layout

```text
smsfwd/
├── build.py                         # Host unit tests + ARMv7l soft-float static build & ELF/VFP verification
├── deploy/
│   ├── provision.sh                 # One-time idempotent NV provisioning & security baseline audit
│   ├── start.sh                     # BusyBox ash boot watchdog (45s rescue delay, 5s->30s->300s backoff, fault LED)
│   └── smsfwd.conf.example          # Key=value configuration template
├── src/
│   ├── core/
│   │   ├── types.hpp                # Error codes, fixed limits, SmsCallback streaming interface
│   │   ├── fixed_str.hpp            # Stack/static bounded string FixedStr<N> (zero heap growth)
│   │   ├── scoped_fd.hpp            # RAII POSIX/Win32 file descriptor wrapper
│   │   ├── config.hpp / .cpp        # Strict key=value parser & startup credential validation
│   │   ├── logger.hpp / .cpp        # Bounded <= 64 KB ramfs logger (/tmp/smsfwd.log) with in-place compaction
│   │   ├── codec.hpp / .cpp         # Base64, URL encoding, UCS-2BE/Emoji -> UTF-8, JSON, HTTP (\r\n\r\n & \n\n, chunked)
│   │   └── state_file.hpp / .cpp    # Bounded <= 4 KB /tmp/smsfwd_state snapshot (4-tuple cross-restart dedup)
│   ├── net/
│   │   ├── trust_anchors.hpp        # Embedded 9 RSA + 2 EC P-384 (ISRG Root X2 / YE) roots + optional DER loader
│   │   ├── dns.hpp / .cpp           # Minimal UDP DNS A resolver (SO_BINDTODEVICE, /proc/net/route check, /dev/urandom)
│   │   ├── sntp.hpp / .cpp          # Minimal UDP SNTP client maintaining monotonic-to-UTC offset for BearSSL X.509
│   │   ├── http_client.hpp / .cpp   # Half-duplex HTTP/1.1 + BearSSL TLS 1.2 (BR_SSL_BUFSIZE_MONO, 32 KB resp cap)
│   │   └── wifi_manager.hpp / .cpp  # SSV6020C safe AP->STA bringup, RAM wifi_cur_state=0 sync, 15s patrol & recovery
│   ├── modem/
│   │   ├── modem_interface.hpp      # Abstract modem boundary for Phase 2/3 replacement
│   │   └── goahead_modem.hpp / .cpp # Loopback 127.0.0.1:80 client (zero steady-state writes, <id>; format)
│   ├── notify/
│   │   ├── notifier.hpp             # Abstract channel interface
│   │   ├── telegram_notifier.hpp/.cpp # Telegram sendMessage (plain text)
│   │   └── qq_notifier.hpp / .cpp   # OneBot /send_msg (auto_escape: true)
│   └── app/
│       ├── led_controller.hpp/.cpp  # Pure RAM sysfs wifi_led driver with priority state machine & drift check
│       ├── sms_pipeline.hpp / .cpp  # sms.db stat watch, concat debounce, decoupled dual-channel retry & cleanup
│       └── main.cpp                 # Fixed 5-step boot order, PID lock, SIGALRM watchdog, 1s single-threaded loop
└── tests/
    ├── test_codec.cpp               # Codec, UCS-2/Emoji, JSON, HTTP \n\n & chunked tests
    ├── test_config.cpp              # Configuration parsing & validation tests
    ├── test_pipeline.cpp            # Debounce, retry/backoff, 429, auth lockout, pressure valve & health tests
    └── test_led.cpp                 # LED priority matrix, sysfs I/O & external drift recovery tests
```

### Key Implementation Highlights

- **Zero-VFP Soft-Float & Zero-`getrandom` Build**: Compiled with Zig (`arm-linux-musleabi -mcpu=baseline`), `-fno-exceptions -fno-rtti -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-threadsafe-statics`, and linked via `zig cc` with minimal C++ ABI hooks to strip `libunwind`. `build.py` verifies the unstripped `.debug` ELF (asserting `.symtab > 100`, `0` VFP/NEON opcodes across `.text` skipping `$d` pools, and `0` `getrandom`/`getentropy`/`arc4random`/`random_device` symbols).
- **Deterministic Low Memory & Zero Runtime Flash Writes**:
  - `HttpClient` uses half-duplex `BR_SSL_BUFSIZE_MONO` (16.7 KB) + fixed 32 KB response buffer;
  - `GoAheadModem::list_sms` streams decoded messages via `SmsCallback` (avoiding large multi-SMS arrays);
  - `SmsPipeline` lazily initializes 32 fixed slots on demand (untouched slots remain unmapped zero pages in `.bss`);
  - Live footprint on ZX297520V3: **~210 KB raw / ~137 KB JFFS2**, **`VmPeak = 496 KB` (< 512 KB)**, **`VmRSS = 268 KB` (< 350 KB)**, **`VmSwap = 0 KB`**;
  - All runtime logs (`/tmp/smsfwd.log` <= 64 KB), snapshots (`/tmp/smsfwd_state` <= 4 KB), `wifi_cur_state=0` sync (`/bin/nv set` without `nv save`), and LED writes (`/sys/class/leds/wifi_led/*`) stay strictly in RAM.
- **SSV6020C Safety & WebUI Unification**:
  - Keeps `sms_wifi_switch=1` (setting `0` powers off GPIO 85 and unloads `ssv6200`, removing `wlan0-vxd`);
  - Disables AP via `/etc_rw/wifi/hostapd/wlan0` UNIX DGRAM `DISABLE`, downs `wlan0` if left `IFF_UP`, waits 3 s for driver cleanup, and syncs RAM NV `wifi_cur_state=0` so WebUI shows AP closed and blocks accidental WebUI AP-off IPC;
  - Spawns `/bin/wpa_supplicant` without `-B` via `fork() + setsid()`, tracks `/tmp/wpa_smsfwd.pid`, enforces `SO_BINDTODEVICE` + `/proc/net/route` sole `wlan0-vxd` assertion, and recovers automatically from AP/STA forbidden-zone drift.

## LED Semantics (Zero Conflict with Factory Firmware)

The ZX297520V3 board exposes 3 independent GPIO LEDs under `/sys/class/leds/`:
- **`modem_b_led` (Blue, GPIO 123)** & **`modem_r_led` (Red, GPIO 124)**: Exclusively owned by factory `zte_mifi` WAN logic (`smsfwd` **never** touches them).
- **`wifi_led` (Green, GPIO 125)**: Driven directly via RAM sysfs by `smsfwd` (`LedController`) and `start.sh` fault fallback. Because `wlan0` is kept `DOWN`, factory `zte_mifi`'s 3 s traffic timer (`mmi_wifi_data_timer_cb`, which only inspects `wlan0`/`wlan0-va0` and ignores `wlan0-vxd`) hits its cached state and performs zero steady-state writes; `LedController` also runs a lightweight 5 s read-only drift check to absorb any trailing 0–3 s write immediately after `wlan0` goes down.

Priority order for `wifi_led`: **`FastBlink > SlowBlink > SolidOn > Off`** (no transient flash on normal SMS delivery).

| Stage / Runtime Condition | Cellular LEDs (`modem_b` / `modem_r`, Factory) | Green LED (`wifi_led`, `smsfwd` / `start.sh`) | At-a-Glance Diagnosis |
|---|---|---|---|
| **Boot Rescue Window** (`0–45s`, AP open, `smsfwd` not started yet) | Red 1 Hz blink (searching) → Blue 1 Hz blink (registered) | **Solid ON** (factory default) | Booting / 45 s AP & ADB rescue window active |
| **Healthy Operation** (STA online, DNS OK, auth OK, all enabled channels healthy) | **Blue 1 Hz blink** (`500/500 ms`, `ppp_disconnected`)<br>or **Red 1 Hz blink** (`500/500 ms`) if cellular drops | **OFF** (`none`, `0`) | **Pure blue blink = all OK**; **pure red blink = cellular lost** |
| **STA Reconnecting / Upstream Down** (Wi-Fi offline or gateway reachable but DNS unreachable) | Factory Blue / Red unchanged | **Slow Blink** (`500 ms on / 1500 ms off`, 2 s cycle) | Wi-Fi disconnected or upstream WAN outage; auto-recovering |
| **Partial Degradation / Backoff** (STA online, but one channel faulted, 429 paused, SMS retrying, or modem 300 s lockout wait) | Factory Blue / Red unchanged | **Solid ON** (`none`, `1`) | Wi-Fi OK, push channel degraded or retry backlog active |
| **Critical Fault** (`AUTH_FAILED` wrong WebUI password, all enabled channels permanently faulted, `wlan0-vxd` missing, or `start.sh` crash-loop / missing conf) | Factory Blue / Red unchanged | **Fast Blink** (`100 ms on / 100 ms off`, 5 Hz) | **Manual intervention required** (check config/logs via USB ADB) |

## Building & Testing

Prerequisites: Zig 0.15.x and BearSSL 0.6 source directory (configured via `ZIG_EXE`/`BEARSSL_DIR` env vars, `third_party/bearssl-0.6`, or gitignored `.toolchain.local.json`).

```sh
python build.py          # Run all PC host unit tests + build & verify ARM static binary
python build.py test     # Run PC host unit tests only
python build.py arm      # Build & verify ARM static binary only
python build.py clean    # Remove build/ artifacts
```

## Deployment Summary

1. Copy `deploy/smsfwd.conf.example` to a local config file and fill in Wi-Fi, WebUI password, and Telegram/OneBot credentials.
2. Run `deploy/provision.sh` once on the dongle via ADB to persist safe NV parameters (`Sleep_interval=-1`, `sms_wifi_switch=1`, `pwron_auto_check=0`, `dial_mode=manual_dial`, `roam_setting_option=off`).
3. Push `build/arm/smsfwd`, `deploy/start.sh`, and your `smsfwd.conf` (`chmod 600`) to `/mnt/userdata/smsfwd/`.
4. Append the single async hook to `/etc/rc` (remounting `/` back to `ro` immediately afterward):
   ```sh
   [ -x /mnt/userdata/smsfwd/start.sh ] && /mnt/userdata/smsfwd/start.sh >/dev/null 2>&1 &
   ```
5. To disable `smsfwd` cleanly without modifying `/etc/rc`, run `adb shell touch /mnt/userdata/smsfwd/disable`.
