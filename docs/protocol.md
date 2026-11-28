# C2 protocol of the analysed build

Recovered statically from the decompiled payload (SHA-256 `52ba8d46…f6b2`) and confirmed in four lab runs.
Function names refer to the Ghidra project of that build.

## Transport

* `POST /` over plain HTTP to the C2 IP (`162.35.243.151:80` in this build), via WinINet.
* Headers: `Content-Type: application/json`, `Cache-Control: no-cache`, `Connection: Keep-Alive`.
  **No `User-Agent` header**, which is unusual and makes a useful network detection.
* One TCP connection per request.

## Message encoding (both directions)

```
body = Base64( RC4( traffic_key, UTF-8 JSON ) )        traffic_key = "ZH29EQfFE9gbsuqFZ2"
```

The client's HTTP routine (`FUN_14000c6d4`) requires status **200**, then Base64-decodes and RC4-decrypts
the reply before handing it to the JSON parser (nlohmann::json). A reply that is plain JSON, HTML or empty
decrypts to garbage, the parser throws, and the client calls `abort()`: the process ends with
`0xC0000409`. This is why a generic fake web server (INetSim) cannot keep the sample running.

`rekit c2 encode` / `rekit c2 decode` apply this encoding to one message.

## Requests

| `type` | Fields | Notes |
|---|---|---|
| `create` | `build` (`"new1"`), `hwid` | First request. The reply is the configuration. |
| `upload_file` | `access_token`, `filename`, `data`, `part_index`, `total_parts` | `filename` and `data` are both Base64. One request per file. |
| `done` | `access_token` | Sent after all modules ran. |
| `loader` | `access_token` | Task check. The reply's `loader` must be an **array** of tasks. |
| `set_load` | `access_token`, `loader_id` | Acknowledges a task. |

`hwid` is derived from the system drive's volume serial number with a linear congruential generator
(`FUN_14003e014`) and formatted like a GUID. It is not the `MachineGuid` and not the SMBIOS UUID.

## Configuration (reply to `create`)

Parsed by `FUN_1400274d8`. Any missing field or wrong JSON type makes the client abort.

| Field | Type | Meaning |
|---|---|---|
| `opcode` | string | `"success"` to run, `"blocked"` to exit immediately (kill switch) |
| `access_token` | string | Echoed in every later request |
| `self_delete` | bool | Delete its own files at the end |
| `take_screenshot` | bool | Upload `screenshot.jpg` (GDI+, quality 70, never written to disk) |
| `loader` | bool | Ask for follow-up payloads |
| `steal_steam` / `steal_outlook` / `steal_foxmail` / `steal_winscp` | bool | Per-application modules |
| `browsers` | array (optional) | Browser targets, see below |
| `plugins`, `files` | array (optional) | Extension and file-grabber rules |

Browser entry (`FUN_140027060`):

| Field | Type | Meaning |
|---|---|---|
| `name` | string | Used in upload paths (`browsers\<name>\<profile>\...`, `keys\<name>\...`) |
| `path` | string | Profile root, appended to the base folder chosen by `type` |
| `soft_path` | string | Browser executable, passed **unchanged to `CreateProcessA`** when `use_v20` is on, so it must be absolute |
| `type` | number | 1 = Chromium under `%LOCALAPPDATA%`, 2 = Chromium under `%APPDATA%`, 3 = Gecko |
| `use_v20` | bool/number | Defeat App-Bound Encryption by injecting into the real browser (below) |
| `parse_cookies`, `parse_logins`, `parse_history`, `parse_webdata` | bool/number | Which databases to take |

`rekit c2 config --validate FILE` checks a configuration against these rules before you serve it.

## What the client does with it (observed)

1. Uploads `system_info.txt` (hwid, OS build, user, host, locale, CPU/RAM/GPU, display, full process list,
   installed programs).
2. For each browser profile (found by looking for `Network\Cookies` in every profile folder):
   * decrypts the `v10` master key from `Local State` with DPAPI and uploads it as `keys\<name>\v10.txt`
     (Base64 of the raw 32-byte key);
   * if a database is locked, uses **Restart Manager** to find the process holding it and **terminates it**
     (`kill_file_lockers`, `FUN_140041178`);
   * copies each database to a random 12-character file in `C:\ProgramData\`, reads it, uploads it, and
     deletes the copy.
3. With `use_v20` on: **early-bird APC injection** (`FUN_140040074`). It starts `soft_path` suspended,
   writes 0x6600 bytes of embedded code (VA `0x140093d20`) into it, queues it with `QueueUserAPC` and
   resumes the thread. The injected code runs inside the genuine browser, where the browser's own elevation
   service will decrypt the app-bound key. It writes that key as 64 hex characters to
   `C:\ProgramData\<hwid>.txt`, which the client reads (waiting up to 15 s), deletes, and uploads as
   `keys\<name>\v20.txt` (Base64 of the hex string).
4. Probes Outlook, Foxmail, WinSCP and Steam registry keys, then uploads `screenshot.jpg`, sends `done`
   and asks for tasks.

## Impact in the lab

| Config | Passwords in stolen `Login Data` | Readable with stolen key? |
|---|---|---|
| `use_v20: false` | `v20` (App-Bound Encryption) | **No**: the `v10` key fails authentication |
| `use_v20: true` | `v20` | **Yes**: the `v20` key decrypts them (`rekit creds`) |
