# Indicators from the analysed sample

Family label as reported by MalwareBazaar: **Stealc**. Everything below comes from our own static and
dynamic analysis of this one build.

## Files

| Item | Value |
|---|---|
| Installer (Inno Setup 6.7.0, fake "Profound" app) | SHA-256 `7c27000125fcd5788f11a5464beb8eb85978c90f532c349c070d0f9f84726738` |
| Final payload (x64 PE, compiled 2026-09-11, imports only KERNEL32) | SHA-256 `52ba8d460ac1c5a47de84c8f5649ba0b521ae5ec8d9ea1c6f019e5ead182f6b2` |
| Install folder | `%LOCALAPPDATA%\Programs\Profound\` (`7za.exe`, `data.7z`, `unins000.exe`, `unins000.dat`) |
| Extraction folder | `C:\ProgramData\<MD5(UTF-16LE(MachineGuid + "\|" + USERPROFILE + "\|2d00d588786cba99"))>\` |
| Loader | `pythonw.exe main.pyw` (Python 3.11 embeddable) in the extraction folder |
| Key cache | `beWJEyPxA.kbt` (8 ASCII digits) in the extraction folder |
| Encrypted payload | `rjIIb.ncm` in the extraction folder |
| Temporary database copies | `C:\ProgramData\[A-Za-z0-9]{12}` (created, read, deleted) |
| v20 key hand-off file | `C:\ProgramData\<hwid>.txt` (64 hex characters, deleted after reading) |

## Registry

| Key | Notes |
|---|---|
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{b858f9b9-4ca9-4075-92a1-684be9460e24}_is1` | `DisplayName = Profound version 5.463.17869`, `Publisher = Profound`, `URLInfoAbout = https://profound.ca/about` |
| `HKCU\Software\Microsoft\RestartManager\Session0000\RegFiles0000` | Transient; holds the locked browser file the stealer is about to unlock |

No persistence (no Run keys, services or scheduled tasks) was observed.

## Process and runtime

| Item | Value |
|---|---|
| Silent relaunch | `<installer>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART` |
| Archive extraction | `7za.exe x data.7z -pMvkCLs7lb1xgTrxs -o"C:\ProgramData\<hash>" -y -aoa` |
| Mutex | `6572be46b14cfcd99cde2397fd4d3579` |
| Environment override | `296BFF57829A4AA2=1` |
| Browser started with no arguments by `pythonw.exe` (v20 path) | `chrome.exe` / `msedge.exe`, immediately followed by the browser's `elevation_service.exe` |
| Browser child processes terminated | via Restart Manager + `TerminateProcess(h, 0)` |

## Network

| Item | Value |
|---|---|
| C2 | `http://162.35.243.151/` |
| Request | `POST /`, `Content-Type: application/json`, **no User-Agent**, body = Base64 |
| Traffic key (RC4) | `ZH29EQfFE9gbsuqFZ2` |
| Build id | `new1` |

## Keys recovered

| Purpose | Value |
|---|---|
| `data.7z` password | `MvkCLs7lb1xgTrxs` |
| Loader ChaCha20 key | `90489725` + 24-byte constant `o1` |
| Payload ChaCha20 key / nonce | `b0eba37b6ac3911f2fcf40fb2e8ffb99f0dcc88eb7f5e510a731f30b844cadd5` / `4809d7cc3fd2ef0beab5d214` |
| Payload string key (RC4) | `HvzQpUk5tV7i1vY1P1` |

## Detection ideas

* HTTP `POST /` with a Base64 body and no `User-Agent` to a bare IP.
* `pythonw.exe` running from a 32-hex-character folder under `C:\ProgramData\`.
* `pythonw.exe` registering browser databases with Restart Manager, or starting a browser with no command line.
* Browser processes exiting with status 0 right after another process's Restart Manager session.
