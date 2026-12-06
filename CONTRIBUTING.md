# Contributing to IPlay: Android

Thank you for helping improve **IPlay: Android**! All contributions are welcome, whether they are bug reports, device compatibility feedback, documentation updates, or pull requests.

## Ways to Contribute

- **Test on different hardware:** Try the app on different Fire TV Sticks/Cubes, Android TV boxes, or Google TV devices and report what works or breaks.
- **Report bugs:** Include as much context as possible so we can reproduce the issue quickly.
- **Submit code or docs:** Fix bugs, improve AirPlay compatibility, polish the TV UI, or clarify setup docs.

## Reporting Bugs

When opening an issue, please include:
1. **TV / Android device model** and Fire OS / Android TV version.
2. **Sender device** (iPhone / iPad / Mac model and iOS / macOS version).
3. **What happened** vs. what you expected.
4. **Diagnostic log** (when reachable on your LAN):
   ```bash
   curl -s http://<fire-tv-ip>:7000/debug-log
   ```
   *(Review the log to remove any personal device names/IPs if needed before posting.)*

## Development Setup

1. Install **JDK 17** and the **Android SDK** (compileSdk 34, minSdk 21).
2. Fork the repository and clone your fork:
   ```bash
   git clone https://github.com/<your-username>/IPlay-Android.git
   cd IPlay-Android
   ```
3. Run the unit tests and build the APK:
   ```bash
   ./gradlew test
   ./gradlew assembleDebug
   python3 run_tests.py
   ```
4. To deploy to a TV on the same network over ADB:
   ```bash
   adb connect <fire-tv-ip>:5555
   ./gradlew installDebug
   ```

See `CLAUDE.md` for architecture details, port assignments, and protocol notes (including BouncyCastle JCE provider rules).

## Pull Request Checklist

- Keep changes focused and well-scoped.
- Ensure `./gradlew test` passes with zero failures.
- Do not commit `local.properties`, `.idea/`, `build/`, `.apk`, or `.hprof` files.
- Ensure any new code is compatible with the project's **GPL-3.0** license.
