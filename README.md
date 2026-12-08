# Razer Battery Tray

An unofficial, independent Windows system-tray battery monitor for the Razer DeathAdder V4 Pro. Shows battery percentage, charging status, low-battery alerts, optional startup with Windows, and automatic refresh every 30 seconds. Uses direct HID battery queries; no Razer Synapse dependency. Other mouse models are not confirmed.

Protocol references: [OpenRazer](https://github.com/openrazer/openrazer) and [HaloBattery](https://github.com/HeyOkay/HaloBattery/blob/main/docs/protocols.md). Not affiliated with Razer.

## Compatibility

- Windows 11 25H2 and 26H2 — tested by the project owner.
- Razer DeathAdder V4 (V4 Pro target) — tested by the project owner.

## Download

Download the unsigned Windows x64 executable from [Releases](https://github.com/ryuuranger/razer-battery-tray/releases) once available. No installation is required.

## Build from source

Go 1.23 or later:

```powershell
go build -trimpath -ldflags="-H windowsgui" -o RazerBatteryTray.exe RazerBatteryTray.go
```

## Release

The GitHub Actions workflow builds the Windows x64 executable. Push a version tag such as `v1.0.0` to create a release, or run the workflow manually.
