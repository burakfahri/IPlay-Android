# IPlay: Android

[![Release](https://img.shields.io/github/v/release/burakfahri/IPlay-Android?style=flat-square)](https://github.com/burakfahri/IPlay-Android/releases/latest)
[![CI](https://github.com/burakfahri/IPlay-Android/actions/workflows/ci.yml/badge.svg)](https://github.com/burakfahri/IPlay-Android/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square)](LICENSE)
[![Android](https://img.shields.io/badge/Android-API%2021%2B-3DDC84?style=flat-square&logo=android&logoColor=white)](https://developer.android.com/)
[![Free & Ad-Free](https://img.shields.io/badge/100%25%20Free-Ad--Free%20%26%20Open%20Source-brightgreen?style=flat-square)](#-license)

A **100% free, ad-free, open-source AirPlay 2 receiver** for Amazon Fire TV and Android TV devices. Your iPhone, iPad, or Mac lists the Fire TV under **Screen Mirroring**, just like an Apple TV — with no subscriptions, no paywalls, and no ads.

> Independent project, not affiliated with or endorsed by Apple or Amazon. AirPlay is a trademark of Apple Inc.

## Features

- **Screen mirroring** from iOS and macOS: H.264 video and AAC audio, with HAP pairing and FairPlay key exchange.
- **AirPlay video**: when you send a video (for example from YouTube or Safari), iOS hands over the stream URL and the TV plays it full screen with ExoPlayer, as an Apple TV does. When the video ends, mirroring resumes.
- **Send Tab to TV**: a Chrome extension (`browser-extension/`) opens the current tab on the TV in the same signed-in session (cookies plus local and session storage). The TV then plays it in its own WebView, including Widevine streams.
- **Discovery that works on Fire TV Wi-Fi**: the app runs its own mDNS responder and keeps senders' ARP entries fresh, because Fire TV's Wi-Fi drops broadcasts when idle.
- **Wake on AirPlay**: if HDMI-CEC standby put the Fire TV to sleep, a connecting sender wakes it up.
- **Native device name**: the receiver advertises the Fire TV's own name, for example "Living Room Fire TV".

## Download & Install

### Option 1: Direct APK (Fire TV / Android TV)
1. Download `IPlay-Android-v1.0.0.apk` from the [**Latest Release**](https://github.com/burakfahri/IPlay-Android/releases/latest) (or via the **Downloader** app / **Obtainium** on Fire TV).
2. Install via ADB from a computer on the same network:

```bash
adb connect <fire-tv-ip>:5555
adb install -r IPlay-Android-v1.0.0.apk
```

### Option 2: Build from Source
1. On the Fire TV, open **Settings → My Fire TV → About** and click **Build** 7 times.
2. Under **Developer Options**, turn on **ADB Debugging**.
3. Build and install:

```bash
adb connect <fire-tv-ip>:5555
./gradlew installDebug
```

Open **IPlay: Android** once. It keeps running as a foreground service, so the TV stays visible in Screen Mirroring.

## Send Tab to TV (Chrome)

1. Download and unzip `IPlay-Chrome-Extension-v1.0.0.zip` from the [**Latest Release**](https://github.com/burakfahri/IPlay-Android/releases/latest) (or use the `browser-extension/` folder directly).
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**, and select the extension folder.
3. On a page you want on the TV, click the extension and enter the TV's IP address and the **Web code** shown in the app.

The code is required because the request carries your session cookies. Only use it on a network you trust.

## Build and test

You need JDK 17 and the Android SDK.

```bash
./gradlew assembleDebug   # build the APK
./gradlew test            # JVM unit tests
python3 run_tests.py      # integration checks (no device needed)
```

## How it works

```
mDNS (_airplay._tcp, port 7000) → AirPlayControlServer → RtspHandler
    → HapPairing (SRP-6a, X25519, Ed25519, ChaCha20-Poly1305) + FairPlay
    → MirroringVideoReceiver / AudioReceiver → MediaCodec
    → /play → AirPlayVideo → ExoPlayer
```

`CLAUDE.md` has the protocol details and constants.

## Credits

Parts of this project are ported from these projects, both GPL-3.0:

- [UxPlay](https://github.com/FDH2/UxPlay): AirPlay video (`/play`, HLS playlists)
- [playfair](https://github.com/EstebanKubata/playfair): FairPlay decryption

The pairing flow was checked against [openairplay/airplay2-receiver](https://github.com/openairplay/airplay2-receiver).

## License

[GNU General Public License v3.0](LICENSE). Because of the GPL-3.0 code above, the project is licensed under GPL-3.0.
