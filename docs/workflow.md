# Lab workflow

How the tools fit into a safe dynamic-analysis run. Adapt names and addresses to your lab.

## 1. Network layout

```
+-------------------------+        host-only network 192.168.56.0/24        +---------------------------+
| Windows 10 x64 victim   |  default gateway + DNS = 192.168.56.101  ---->  | REMnux / Linux analysis   |
| 192.168.56.20           |                                                  | 192.168.56.101            |
| ProcMon, Regshot,       |                                                  | INetSim (DNS, HTTP, ...)  |
| Process Explorer,       |                                                  | rekit c2 serve :8080      |
| Autoruns, WinDbg        |                                                  | tcpdump                   |
+-------------------------+                                                  +---------------------------+
```

* No NAT / bridged adapter on either VM. Defender off on the victim only.
* Bind INetSim to the host-only address (`service_bind_address` and `dns_default_ip` = `192.168.56.101`).
  Binding to `0.0.0.0` fails on systems where `systemd-resolved` already owns port 53.
* Send the hard-coded C2 IP to the fake server (rules are lost on reboot):

```bash
sudo iptables -t nat -A PREROUTING -d 162.35.243.151 -p tcp --dport 80 \
     -j DNAT --to-destination 192.168.56.101:8080
```

## 2. Before each run (REMnux)

```bash
sudo inetsim                                         # terminal 1
rekit c2 serve --config lab.json --port 8080 --out runN   # terminal 2
sudo tcpdump -i enp0s3 -w runN.pcap                  # terminal 3
curl -s http://192.168.56.101:8080/                  # should print a Base64 string
```

`rekit c2 config > lab.json` prints a configuration that runs every module and keeps the files
(`self_delete: false`). Use `rekit c2 config --v20` to enable the App-Bound-Encryption bypass path.

## 3. The run (Windows)

1. Restore a clean snapshot. Take Regshot shot 1.
2. Start ProcMon (default filters) and Process Explorer.
3. Run the sample; wait for `done` and `loader` in the fake-C2 console.
4. Stop ProcMon; save as PML **and** CSV (File > Save > All events > CSV).
5. Regshot shot 2 + compare; Autoruns; take a snapshot of the infected state.

## 4. After the run

```bash
rekit report procmon runN.csv -p <sample>.exe -o runN.html            # what happened, grouped
rekit report regshot diff.txt --denoise -o regshot.md                 # persistent changes
rekit report regshot diff.txt -i <install-dir> -i <uninstall-guid>    # just the sample's keys/files
rekit c2 pcap runN.pcap --host <c2-ip> --extract rebuilt --jsonl c2.jsonl
rekit creds logins "rebuilt/browsers/Chrome/Default/Login Data" --key rebuilt/keys/Chrome/v10.txt
```

The pcap-rebuilt files should match `runN/uploads/manifest.csv` (same SHA-256), which cross-checks the
fake server against the wire.

## 5. Debugger targets

Because the payload is mapped at its preferred base (`0x140000000`), WinDbg return addresses match Ghidra
addresses directly. Useful breakpoints for this family:

| Breakpoint | Arguments to record (x64: RCX, RDX, R8, R9) |
|---|---|
| `RstrtMgr!RmRegisterResources` | `du poi(@r8)`: the locked file |
| `KERNELBASE!OpenProcess` | RCX = access (1 = terminate), R8 = PID; `k 5` tells Restart Manager's own calls from the payload's |
| `KERNELBASE!TerminateProcess` | RCX = handle (`!handle @rcx f`), RDX = exit code |
| `KERNELBASE!CreateProcessA` | creation flags (4 = suspended) when `use_v20` is on |
| `KERNELBASE!VirtualAllocEx`, `WriteProcessMemory`, `QueueUserAPC` | the injection sequence |

## 6. Cleanup check

```bash
rekit report regshot after_cleanup_diff.txt -i <uninstall-guid> -i <install-dir> -i <hash-dir> -i AppCrash_pythonw
```

Every artefact should appear under a "deleted" section and nowhere else.
