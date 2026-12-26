# TwinGuard

Rogue Wi-Fi and evil-twin detector for Windows 10/11 and Android 8+.

TwinGuard scans nearby access points and explains, with evidence, when one looks like a fake: open copies of protected networks, unknown access points using a trusted name, cloned hardware addresses, look-alike names, KARMA behaviour and security downgrades. It only listens. All data stays on the device.

## Download
- Windows 10/11: [TwinGuard.exe](download/TwinGuard.exe)
- Android 8+: [TwinGuard.apk](download/TwinGuard.apk)

The apps are not signed with a commercial certificate, so Windows and Android may show a warning on first install.

## Layout
- `core/engine.js`: detection rules shared by both apps
- `ui/`: interface, bundled into a single HTML file
- `win/`: Windows host in Go (Native Wi-Fi API, WebView2)
- `android/`: Android host in Java
- `test/`, `tools/`: tests and build scripts

## Build
```sh
python3 tools/build_ui.py
cd win && unzip third.zip && GOFLAGS=-mod=mod GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -H windowsgui" -o ../dist/TwinGuard.exe .
KS_PASS=your-password ANDROID_JAR=/path/to/android-34/android.jar tools/build_android.sh
```
Create `dist/` first. `third.zip` holds the bundled Go libraries. The Android script makes a signing key on first use; never commit it.

## Test
`node --test test/engine.test.js`

## Limits
A perfect clone can pass unnoticed while the genuine access point is off, and deauthentication attacks need a monitor-mode adapter to see. A clean result is not a guarantee.

## Third-party
`win/third.zip` holds the parts used of go-webview2 and golang.org/x/sys, and `ui/fonts` holds Hanken Grotesk and IBM Plex Mono, each under its own licence.
