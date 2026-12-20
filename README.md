# B4A Bridge APK Sender

A desktop app that connects to [B4A-Bridge](https://www.b4x.com/) over Wi-Fi, lets you drag and drop an Android APK, shows full app details and signing key information, and sends the APK to the phone.

## Features

- Connect to B4A-Bridge (auto-discovery on the local network, manual IP/port).
- Drag & drop an `.apk` file (or browse).
- Show app details: package, version, SDK levels, permissions, icon.
- Show signing key / certificate details.
- Send the APK to the phone with a progress bar.
- Live device log with filter, color, auto-scroll, pause, clear, save.
- ADB Logcat tab: view logs from a USB or Wi-Fi device.
- Proxy tab: run mitmweb to inspect all network requests of any app without changing the app.

## Requirements

- Python 3.10+
- `tkinterdnd2`, `Pillow`
- Android SDK tools: `aapt`, `apksigner`, `adb` (paths configured in `main.py`)
- `mitmweb` (mitmproxy) for the Proxy tab
- B4A-Bridge running on the Android device

Install Python deps:

```bash
pip install -r requirements.txt
```

## Run

```bash
python main.py
```

or on Windows:

```bat
run.bat
```

## Configuration

Edit the tool paths near the top of `main.py` if your Android SDK is installed elsewhere:

- `aapt.exe`
- `apksigner.bat`
- `keytool.exe`
- `adb.exe`
- `mitmweb.exe`

## Notes

- The Proxy tab uses port `8888` by default (port `8080` is often in use).
- Keep-alive pings keep the B4A-Bridge connection stable.
- For wireless ADB on Android 11+, use the **Pair** button with the pairing IP:port and 6-digit code shown on the phone, then **adb connect** with the connection IP:port.

## License

MIT

## Author

[chehresay](https://github.com/chehresay)