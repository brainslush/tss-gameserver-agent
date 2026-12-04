# Game-server web panel – interface handoff

**For:** the session that builds the web panel (developed on Linux).
**Source:** analysis of the production Windows host, 2026-12-03/04. All samples in this package are real output from that host, with secrets and personal data redacted.
**Scope:** this document describes **what the panel has to talk to and how it behaves**. Architecture, language, framework, UI and API design are deliberately left to you.

---

## 0. TL;DR

* The game servers are **ordinary Windows services**. Today they're managed by **FireDaemon Pro 4.6.3**. Some may move to **Servy 11.1** (open source) later, and both will coexist for a while.
* **Start/stop/status** of any service goes through the **Windows Service Control Manager (SCM)**. That works the same for FireDaemon and Servy services. This is the primary control interface.
* **Reading a service's configuration** (program, working dir, parameters) needs a manager-specific CLI: `FireDaemon.exe --export` (XML) or `servy-cli export` (JSON). Both need admin rights, and both return **secrets** (the HC server password is a command-line parameter).
* **Log paths are inferred** from the configuration: `-profiles=` (relative to the working dir) holds the Arma `.rpt` files, and `-config=` → `server.cfg` → `logfile=` gives the console log. See §8.
* **Scope restriction to TSS services** has no native tag mechanism. Use a configurable allowlist of glob/regex patterns over the **Windows service name** (§4).
* The control part **must run on the Windows host** (or as an agent there). It can't run on Linux. Build against an abstraction and use `samples/` as fixtures/mocks.
* There's no API in FireDaemon Pro itself. FireDaemon Fusion (its old web UI/REST API) is **disabled on purpose and must not be used** (§2.3).

---

## 1. Host facts

| Item | Value |
|---|---|
| OS | Windows Server 2019 Standard (10.0.17763), **German locale** |
| Shell available | Windows PowerShell 5.1 (no PS 7 installed) |
| CPU / RAM | i7-8700 (6C/12T), 128 GiB |
| Game | Arma 3 dedicated server 2.22.154045 (`arma3server_x64.exe`) |
| Service managers | FireDaemon Pro 4.6.3 (`C:\Program Files\FireDaemon Pro\FireDaemon.exe`), Servy 11.1 (`C:\Program Files\Servy\servy-cli.exe`) |
| Public DNS name | `server.arma-sg.de` |
| Free/former panel port | TCP 20604 (Fusion, now disabled; its firewall rule is disabled too) |

**Localisation trap:** `sc.exe`, `net.exe` and Windows error texts are **German** (e.g. FireDaemon prints `Der angegebene Dienst ist kein installierter Dienst.`). PowerShell's `Get-Service` displays dates as `04.12.2026`. **Never parse localized text.** Use exit codes, enum/numeric values or JSON (`ConvertTo-Json`), and format timestamps as ISO 8601 yourself.

---

## 2. Architecture of what you control

```
            Windows SCM  (start / stop / query, service DACLs)
                │
   ┌────────────┴─────────────┐
   │ FireDaemon service        │ Servy service
   │ ImagePath:                │ ImagePath:
   │  "…\FireDaemon.exe" -s    │  "C:\ProgramData\Servy\Servy.Service.CLI.exe" "<name>"
   │   (one FireDaemon.exe     │   (wrapper; gets its config from the "Servy" host
   │    process per service)   │    service over a local named pipe)
   │        │ child           │        │ child (+ conhost.exe)
   └────────┼──────────────────┴────────┼────────
            ▼                           ▼
      arma3server_x64.exe  (session 0, LocalSystem, has a hidden window)
```

### 2.1 How to tell which manager owns a service
Look at the service's `PathName` (`Win32_Service.PathName`, or registry `ImagePath`):

| PathName pattern | Manager |
|---|---|
| `"C:\Program Files\FireDaemon Pro\FireDaemon.exe" -s` | FireDaemon Pro |
| `"C:\ProgramData\Servy\Servy.Service.CLI.exe" "<service name>"` | Servy |
| `"C:\ProgramData\Servy\Servy.Host.exe"` (service name `Servy`) | Servy's own host. **Infrastructure, never show or control it.** |

The FireDaemon `DisplayName` is automatically prefixed with `FireDaemon Service: `. The definition-level display name (in the XML) doesn't have the prefix.

### 2.2 Why there's no DLL wrapper in this package
FireDaemon's `Core.dll` exports ~325 **undecorated-C++ (MSVC-mangled) symbols** (`CService`, `CServiceManager`, `ServiceDefinitionXmlFacilities`, …). There are no headers or docs, and it's bound to the exact build (`Core-edd8180f.dll`).
* FireDaemon's license explicitly forbids "reverse engineer, decompile, disassemble or otherwise reduce the Software to human readable form" (`license.txt`, lines 101–103).
* `FireDaemon.exe` (the documented CLI) is a thin front-end to exactly this library, so the CLI already exposes everything the DLL does.
* The DLLs are Windows PE binaries and are no use on Linux anyway.

→ **Use the CLI** (§6). The DLLs aren't included.

### 2.3 FireDaemon Fusion – do not use
Fusion 6.6.5 used to provide a web UI and REST API (port 20604). It's **stopped, set to Disabled, and its firewall rule is disabled** on purpose. Reasons: OpenSSL 1.1.1q (EOL), jQuery UI 1.12.1 (XSS CVEs), it was internet-exposed, and its API can create services running as SYSTEM, browse the filesystem and reboot the host. The owner decided not to use it. Don't build on it, and don't re-enable it.

### 2.4 Where the panel must run
SCM control, the CLIs and the log files are all local to the Windows host. The panel (or at least a backend agent of it) has to run **on that host**, typically as a Windows service. Use a language/runtime that runs on Windows. Develop against an interface with two implementations: a **real Windows backend** and a **mock backend fed by `samples/`**.

---

## 3. Service inventory

Snapshot 2026-12-04: `samples/scm/all-managed-services.txt`. **In scope (TSS):**

| Service name (key) | Manager | Role | Start mode | Notes |
|---|---|---|---|---|
| `TSS Combat Server` | FireDaemon | Arma server | Auto (delayed) | **Running**. Game port 2330/UDP, Steam query 2331/UDP |
| `TSS-HC1` | FireDaemon | Headless client → 2330 | Manual | Running |
| `TSS-HC2` | FireDaemon | Headless client → 2330 | Manual | Stopped |
| `Clone-1-of-TSS Combat Server` | FireDaemon | Arma server ("Sahara") | **Disabled** | Also uses port 2330, so it **can't run at the same time as TSS Combat**. Display name contains invisible **U+206B** (`ASG/T\u206BSS Sahara`). |
| `Servy-TSS-Combat` | Servy | Same game server as `TSS Combat Server` | Manual | Stopped. Migration test copy |
| `Servy-TSS-HC2` | Servy | Same HC as `TSS-HC2` | Manual | Stopped. Migration test copy |

**Out of scope (for now):** `ASG-*`, `ASG Backup TS` (TeamSpeak), `Servy-ASG-HC3`, the `Servy` host.

**Duplicates during migration:** a game server can exist twice (FireDaemon + Servy copy). **Only one of the pair may run at a time** (same ports, same profile folders). The panel should treat the pair as one logical game server (§9) or at least warn. Starting one while the other is running must be refused.

---

## 4. Restricting the panel to certain services ("tags")

### 4.1 There are no tags
* Windows services have no tag/label concept. (The registry `Group` value is a *load-order group* and affects boot ordering. Don't misuse it.)
* FireDaemon 4 service definitions have no tag field (`Identification` only has `name`, `displayName`, `description`, …).
* Servy has no tags either (name, display name, description only).

### 4.2 Required behaviour: a configurable allowlist
* Patterns are matched against the **service name** (the SCM key, e.g. `TSS-HC1`), **case-insensitively** (SCM names are case-insensitive). **Don't** match on `DisplayName`: it has the FireDaemon prefix, can contain invisible Unicode (U+206B above), and can change.
* Support `glob` and `regex` (owner's request). Regexes must be **anchored**.
* **Default deny.** A service that matches no include pattern doesn't exist as far as the panel is concerned. Apply the filter **server-side on every operation**: list, status, start, stop, restart, config read and **log access**. Never accept a raw service name or path from the client without checking it against the filter.
* Always exclude infrastructure (`Servy`), even if a pattern matches it.
* Optional `exclude` patterns are evaluated after `include`.

Patterns that select exactly the TSS set above:

```yaml
# glob
include: ["TSS*", "Servy-TSS-*", "Clone-*-of-TSS*"]
# regex (equivalent)
include: ['^(Servy-)?TSS([ -].*)?$', '^Clone-\d+-of-TSS']
```
See `config/panel-config.example.yaml`. *Pitfall:* `*TSS*` would also work today, but it's fragile (any future name containing "TSS").

**Alternative pseudo-tag (not set up, only if the owner wants it):** put a marker like `[panel:tss]` into the service **description** (FireDaemon: XML `Identification@description` + re-import; Servy: `--description`), then match on that. Pattern-on-name is simpler and needs no change on the host.

### 4.3 Defense in depth (recommended, owner decides)
The allowlist can also be enforced by Windows: run the panel under a dedicated non-admin account and grant that account `SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_INTERROGATE` **only on the TSS services** (service security descriptor via `sc.exe sdset`). Then a bug in the panel can't touch other services. Caveat: reading configs through `FireDaemon.exe`/`servy-cli` needs **admin**. See §6.4 for the options.

---

## 5. Interface A – Windows SCM (primary control plane)

Use the native service API from your runtime (e.g. OpenSCManager/OpenService/QueryServiceStatusEx/StartService/ControlService). Alternatively use PowerShell `Get-CimInstance Win32_Service` / `Start-Service` / `Stop-Service` and JSON output.

**Example record:** `samples/scm/win32_service_tss.json`

| Field | Values seen / meaning |
|---|---|
| `Name` | service key (use as ID) |
| `State` | `Running`, `Stopped`, `Start Pending`, `Stop Pending` (Win32_Service strings; the native API uses numeric `SERVICE_*` states) |
| `StartMode` | `Auto`, `Manual`, `Disabled` (+ `DelayedAutoStart` true/false) |
| `ProcessId` | PID of the **wrapper** (`FireDaemon.exe` or `Servy.Service.CLI.exe`), **not** the game. 0 when stopped. |
| `PathName` | identifies the manager (§2.1) |
| `Description` | free text |

**Behaviour you must account for:**
* **Start** returns once the wrapper reports *Running*. The game process appears ~0.1–5 s later (FireDaemon waits its `delay` of 3000 ms first). The game is **not ready** for another 1–2 minutes (§7).
* **Stop** is graceful for both managers (§7.2). It typically completes in **2–6 s**, at most ~75 s with Servy (pre-stop hook timeout).
* **Never kill `arma3server_x64.exe` directly.** Both managers treat that as a crash and **restart it automatically** (Servy after 25 s). Killed headless clients also leave **ghost clients** on the game server (§7.3). Always stop through the SCM.
* Disabled services can't be started (SCM error 1058). Show that as a state, not as a failure.
* **Servy-specific:** opening the Servy Manager GUI on the host for the first time after a Servy install/update **stops and restarts all Servy services** (observed 2026-12-04 00:48). Expect unexplained restarts and show them in the UI (state history), but don't treat them as panel errors.

---

## 6. Interface B – FireDaemon Pro CLI (config + PIDs)

**Binary:** `C:\Program Files\FireDaemon Pro\FireDaemon.exe`. **Requires an elevated/admin context.** Full help text: `reference/firedaemon-cli-help.txt`. Real outputs: `samples/firedaemon/cli-output.txt`.

| Purpose | Command | Output (stdout) | Exit |
|---|---|---|---|
| list FD services | `--list` | one service **name** per line | 0 |
| status | `--status "<name>"` | `Service "TSS-HC1" is in status 'Running'.` | 0 |
| status + PIDs | `--status "<name>" --pid` | `… 'Running'. Service PID: 15720. Program PID: 16928.` | 0 |
| unknown service | `--status "NoSuchSvc"` | `Error while receiving service 'NoSuchSvc' status.` + localized detail | **1** |
| start/stop/restart | `--start` / `--stop` / `--restart "<name>"` | `Service 'X' successfully started.` (etc.) | 0/1 |
| export definition | `--export "<name>" "<file>"` | writes XML to `<file>` | 0/1 |
| edit attributes | `--edit "<name>" --Parameters="…"` (see help) | | 0/1 |

**Gotchas:**
* `--export` **only writes to a file**. `-` as the filename creates a file literally named `-` in the current directory; it doesn't write to stdout. The export contains the **plain-text HC password**. Export into a private temp dir, parse, and **delete immediately**. Never cache it unencrypted or send it to the browser.
* For start/stop, prefer the SCM (§5) and use the CLI only for config and `--pid`.

### 6.1 XML definition (FireDaemon 4, `fd:version="5"`)
Samples: `samples/firedaemon/export-*.xml` (TSS Combat, TSS-HC1, Sahara). Vendor references: [XML tag reference](https://kb.firedaemon.com/support/solutions/articles/4000152377), [CLI reference](https://kb.firedaemon.com/support/solutions/articles/4000152285), [import/export](https://kb.firedaemon.com/support/solutions/articles/4000152374-firedaemon-pro-service-definition-import-and-export).

Fields the panel needs:

| XPath | Meaning |
|---|---|
| `/Service/Identification/@name` | service name (= SCM key) |
| `/Service/Identification/@displayName`, `@description` | display text (without the "FireDaemon Service:" prefix) |
| `/Service/Identification/@startUpMode` | observed: `0` = Manual, `2` = Disabled, `3` = Automatic (delayed) |
| `/Service/Program/@executable` | game exe (absolute) |
| `/Service/Program/@workingDir` | **base for all relative paths** in the parameters |
| `/Service/Program/@parameters` | command line (Windows quoting), contains secrets |
| `/Service/Program/@delay` | ms before launch (3000) |
| `/Service/Options/UponExit` (7), `ShutdownType` (2), `ShutdownDelay` (5000) | restart and stop behaviour; see the vendor reference for the enum meanings |
| `/Service/EventPrograms/OnLaunchProgram` | pre-launch hook. **Note:** the configured script `C:\Games\Arma3\A3Files\tss_combat1_var.ps1` **doesn't exist** (known, harmless) |

### 6.2 Runtime info in the registry (undocumented, observed)
`HKLM\SYSTEM\CurrentControlSet\Services\<name>\RuntimeInfo\ProcessInfo`: `ProcessID` (game PID), `ProcessMemUse` (bytes), `ProcessCpuUse` (%), `ProcessState` (1 = running). Absent for services that aren't running. Sample: `samples/scm/firedaemon-runtimeinfo-TSS-HC1.txt`. This is handy for metrics without admin, but it's **undocumented**. Prefer the process lookup (§6.3) and use this as a fallback.

### 6.3 Finding the game process (both managers)
Game PID = the child of the wrapper PID: `Win32_Process` where `ParentProcessId = <service ProcessId>` and `Name = 'arma3server_x64.exe'` (Servy also has a `conhost.exe` child, so ignore that). Process start time ↔ RPT file name (§8.3).

### 6.4 Privilege options (owner/implementer decide)
Reading configs (both CLIs) and reading other processes' details need admin. Possible approaches:
1. The panel backend runs as an admin/LocalSystem service. Simplest, but highest impact if compromised.
2. A small **privileged helper** that resolves configs and log paths for allowlisted services only (on demand or on a schedule) and hands **redacted** results to an unprivileged web process. The web process controls services via the SCM DACL grants from §4.3.
3. Static configuration: log paths entered by the admin. That loses the "inference" feature.

---

## 7. Interface C – Servy CLI

**Binary:** `C:\Program Files\Servy\servy-cli.exe` (also PowerShell module `C:\Program Files\Servy\Servy.psm1`). **Requires admin.** Docs: <https://github.com/aelassas/servy/wiki/Servy-CLI>. Real outputs: `samples/servy/cli-output.txt`.

| Purpose | Command | Output |
|---|---|---|
| list | `show` | fixed-width table (NAME, DISPLAY NAME, DESCRIPTION, STARTUP TYPE, STATUS, PID) |
| details | `show -n <name>` | key/value text. **Parameters masked as `********`** |
| status | `status -n <name>` | `Service status for 'X': Running`. One of `NotInstalled, Stopped, StartPending, StopPending, Running, ContinuePending, PausePending, Paused, Unknown`. **Exit code 0 even for `NotInstalled`.** |
| start/stop/restart | `start\|stop\|restart -n <name> [-q]` | `Service 'X' started successfully.` |
| export config | `export -n <name> -c json -p <file>` | JSON file with **plain-text parameters** (secrets). Same temp-file discipline as FireDaemon. |

Export fields used for inference (`samples/servy/export-Servy-TSS-HC2.json`): `ExecutablePath`, `StartupDirectory`, `Parameters`, `StdoutPath`, `StderrPath`, `StartupType` (numeric. Observed `3` = Manual, which matches the SCM start-type values, so presumably 2 = Automatic and 4 = Disabled), `PreStop*`.

**Servy-specific logs** (all on the host):
* `C:\ProgramData\Servy\logs\services\<name>\Servy.Service.log`: wrapper lifecycle (start, stop, recovery, restarts). Timestamps in **UTC**, format `[2026-12-03 23:44:25.174Z] [INFO] | …`. Sample: `samples/servy/Servy.Service.log.excerpt`.
* `StdoutPath` / `StderrPath` from the export (default above folder `stdout.log`/`stderr.log`, size-rotated 10 MB × 5). Arma writes almost nothing there.
* `…\<name>\prestop-hook.log`: written by the graceful-stop hook (`reference/Stop-ArmaGracefully.ps1`). It records whether Arma exited gracefully.
* Windows Event Log `Application`, provider `Servy` (sample: `samples/servy/eventlog-application-Servy.txt`). FireDaemon Pro is registered as a provider but **logged nothing**.

### 7.1 Lifecycle and timing (measured on this host)
| Phase | Signal | Time after start |
|---|---|---|
| wrapper running | SCM `Running` | < 1 s (Servy), a few seconds (FireDaemon) |
| game process exists | child PID | ~0.1 s (Servy), ~3–5 s (FireDaemon, `delay` + broken hook) |
| server listening | RPT `Initializing Steam server - Game Port: 2330, Steam Query Port: 2331` | ~50 s |
| visible in server browser | RPT `Connected to Steam servers` | ~51 s |
| first network diagnostics | RPT `*** Start: Players Networking Diagnostics ***` | ~110 s, then every 60 s |
| HC connected | `headlessclient` entry in the server's diagnostics block | ~1–2 min after the HC started (HC must start after or with the server; it retries on its own) |
| HC after server restart | reconnects **by itself** without being restarted (verified) | ~2 min |

### 7.2 Stop semantics
* FireDaemon closes Arma gracefully (observed: every FireDaemon-stopped RPT ends with the clean-shutdown marker).
* Servy's own Ctrl+C **doesn't work for Arma** (a GUI app), so Servy services for Arma have a **pre-stop hook** that posts `WM_CLOSE` to the Arma window and waits ≤ 60 s. Verified: Arma exits in ~3–4 s. Without the hook, Servy hard-kills.
* A clean exit is visible in the RPT as the last lines `Memory should be free now.` / `<n> B not deallocated` (§8.4). Its absence after a stop means a hard kill or crash.

### 7.3 Ghost headless clients
When an HC is **hard-killed**, the server keeps listing a `headlessclient` in its diagnostics indefinitely (observed > 15 min despite `disconnectTimeout = 60`). It logs `Slow network for player name='headlessclient' … DisconnectTimeout too high (0/60000 ms)`. Only a server restart clears it. Consequences for the panel:
* "HC connected" from diagnostics is ambiguous after a hard kill. Count entries per block, and treat that line as a ghost indicator.
* The console log line `Player headlessclient connected (id=HC<pid>)` carries the **HC's PID**. That's the reliable mapping, but that log is buffered (§8.5).

---

## 8. Logs: inference, formats, serving

### 8.1 Log sources per service type
| Source | Applies to | Path rule |
|---|---|---|
| **Arma RPT** (main log) | server + HC | `<profilesDir>\<exeBaseName>_YYYY-MM-DD_HH-MM-SS.rpt`, e.g. `arma3server_x64_2026-12-04_00-41-10.rpt` |
| **Arma console log** | server only (needs `logfile=` in server.cfg) | `<profilesDir>\<logfile stem>_<armaPID><logfile ext>`, e.g. `Combat_server_15968.log` |
| Servy wrapper log / stdout / stderr / hook log | Servy services | §7 |

### 8.2 Inference algorithm (all paths case-insensitive, Windows semantics)
1. Get `executable`, `workingDir`, `parameters` (FireDaemon XML §6.1 / Servy JSON §7).
2. Tokenize `parameters` with **Windows command-line rules** (`CommandLineToArgvW` semantics: whitespace-separated, `"…"` quoting, backslash-quote rules).
3. If a `-par=<file>` token exists, resolve `<file>` against `workingDir` and read it: **one argument per line**, UTF-8/ANSI, CRLF, may contain quotes (`-mod="C:\…\@ace"`), blank lines possible. Merge its arguments with the command-line arguments.
   *Observed:* `-profiles` is always on the command line, while `-port`, `-config`, `-cfg` and the mods are in the par file. Handle both locations.
4. `profilesDir` = value of `-profiles=`, resolved against `workingDir` if relative. *(If `-profiles` is missing, Arma's default is the service account's `%LOCALAPPDATA%\Arma 3`, for LocalSystem `C:\Windows\System32\config\systemprofile\AppData\Local\Arma 3`. That case wasn't observed on this host.)*
5. RPT files = `profilesDir\<basename(executable) without .exe>_*.rpt`. **Current** = the one whose timestamp equals the game process start time (local time, ±2 s). Otherwise take the newest by name. Observed: at most **10** RPT files per profile dir (Arma deletes older ones), so file IDs aren't stable forever.
6. Server vs HC: `-client` present → **headless client**. `-connect=<host>:<port>` gives the server's game port.
7. Server only: `-config=<file>` (here absolute; resolve against `workingDir` if relative) → read `server.cfg` (C-like syntax, `key = value;`, `//` comments). Use **only** `logfile` and `timeStampFormat`, never serve or store this file: it contains `password`/`passwordAdmin`. Console log = `profilesDir\<stem>_<armaPID>.log`.
8. Game port: `-port=` (default 2302 if absent). Steam query port = game port + 1 (confirmed: 2330/2331).

**Worked examples with expected results:** `samples/expected-inference.json`. Use them as unit-test vectors together with `samples/firedaemon/*.xml`, `samples/servy/*.json`, `samples/arma/*`. Profile folder listings: `samples/arma/profile-dir-listings.txt`.

**Note the casing:** existing configs mix casings for the same folder (e.g. `-profiles=Servers\WW2server\logs` vs `-par=Servers\WW2Server\…` on an ASG service). Compare paths case-insensitively.

### 8.3 RPT format
* **Encoding:** UTF-8 **without** BOM, **CRLF**, lines can be long (>300 chars). Contains `➥` and other non-ASCII characters.
* **Header block** (`=====` framed): line 3 is the full command line. **Arma masks `-password=` as `*****`**, but still run a redaction pass before serving. `Current time:  2026/12/04 00:41:10` = start (local time).
* **Timestamps – two formats in the same file:**
  * short: `" 0:41:10 message"` → `^\s?(\d{1,2}):(\d{2}):(\d{2}) ` (no date). Used by HCs throughout, and by the server until `server.cfg` is loaded.
  * full: `"2026/12/04,  0:42:00 message"` → `^(\d{4})/(\d{2})/(\d{2}),\s+(\d{1,2}):(\d{2}):(\d{2}) ` (server after `timeStampFormat=full` takes effect).
  * Date for short lines: take it from the file name / header, and **increment on midnight rollover** (hour goes down).
* Continuation lines don't start with a timestamp (e.g. ` ➥ Context: …`). Attach them to the previous entry.
* Mostly mod-loading noise (warnings). Sizes observed: ~300 KB right after startup (≈3,000 lines). An idle TSS server adds ~14 KB/h (diagnostics). The AntiStasi server's RPT reached 2.3 MB after 11 days. With players/missions, expect more.
* Samples: `samples/arma/server.rpt.excerpt` (full lifecycle incl. graceful stop), `samples/arma/server-running.rpt.tail` (steady state), `samples/arma/hc.rpt.excerpt`.

### 8.4 Useful markers (regexes, after stripping the timestamp)
| Event | Pattern |
|---|---|
| server listening | `^Initializing Steam server - Game Port: (\d+), Steam Query Port: (\d+)` |
| in server browser | `^Connected to Steam servers` |
| diagnostics block | `^\*\*\* Start: Players Networking Diagnostics \*\*\*` … `^\*\*\* End: …`, every `-networkDiagInterv` s (60) |
| player/HC in block | `^\s+(.+?) bandwidth=<([\d,]+)> ping=<([\d,]+)> desync=(-?\d+)` (HCs are named `headlessclient`; others are **player names = personal data**) |
| ghost HC | `^Slow network for player name='headlessclient'.*DisconnectTimeout too high` |
| HC got session | `^sessionID: [0-9a-f]+` (HC RPT; last line written while connected) |
| clean shutdown | `^Memory should be free now\.` followed by `^\s*\d+ B not deallocated` |

### 8.5 Console log (server only)
`samples/arma/console-log.sample` (anonymized). UTF-8 **with BOM**. Format `HH:MM:SS message` (no date; the date comes from the file mtime/RPT). It contains the human-readable events: `Player X connecting/connected (id=<SteamID64>)`, `Player headlessclient connected (id=HC<pid>)`, `Admin logged in, player: …, IP: …`, `Mission … read from bank.`, `Game started.`, `Game finished.`, and a `class Session { … }` stats block at the end.
**It's heavily buffered:** the file of the running server is often **0 bytes** until the server exits. Don't rely on it for live status.

### 8.6 Serving logs (requirements)
* Only serve files from **inferred locations of allowlisted services** (RPT, console log, Servy logs). **Never take a path from the client.** Address logs as `(service, logKind, fileId)` and resolve server-side. Reject `..`, symlinks/junctions, and anything outside the resolved directory.
* Never serve `server.cfg`, `parameters.cfg`, `*.cfg` files or the CLI exports (secrets).
* Files are **being written while you read**. Open with shared read/write (Windows `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`), or tailing will fail or block Arma.
* Support tail/follow (live view) and ranged download. Files are up to several MB.
* **Personal data (GDPR, German operator):** player names, SteamIDs and IPs appear in diagnostics blocks and console logs. The panel needs authentication. Consider role-based visibility or masking, and log who viewed what.
* Apply a redaction filter for `-password=…` and `password = …` patterns on everything served, as a second safety net.

---

## 9. Optional: status without logs – Steam A2S query
Each Arma server answers the standard **Valve A2S_INFO** query on the **Steam query port** (game port + 1, UDP). Verified locally against TSS Combat (127.0.0.1:2331): name `=TSS= Combat Server - www.tactical-stealth-squad.de @ Joined Se…` (truncated), map empty, game `Waiting` (no mission running), players `0 / 64`. Headless clients are **not** counted as players. A2S needs no admin rights and works from Linux too, so it's ideal for "is it up / player count" and for testing from your dev machine (if the port is reachable from outside; not verified). The protocol includes the challenge round-trip (`0x41` response → resend with challenge).

---

## 10. Logical grouping (game server ↔ HCs ↔ services)
For a usable UI, group services into **game instances**:
* An instance = a server service + the HC services whose `-connect=…:<port>` equals the server's game port (TSS: port 2330 → `TSS Combat Server` + `TSS-HC1`, `TSS-HC2`; Sahara also uses 2330).
* Migration duplicates (FireDaemon + Servy copy of the same server or HC) share `executable` + `profilesDir`. Group them, show which manager is active, and **block starting a second one**.
* Since the grouping can be ambiguous (two servers on the same port), allow an explicit override in the config (see the example config).

---

## 11. Security requirements (non-negotiable)
* HTTPS only, authenticated, no anonymous access. Brute-force protection.
* Bind to the minimal interface. Expose publicly only if needed, behind a firewall rule restricted to admin IPs if possible.
* Allowlist enforced server-side for every operation (§4). Default deny.
* No secrets to the browser: redact parameters (`-password=`), never return raw `PathName`/`parameters`/exports.
* Temp files containing exports: private directory, deleted immediately.
* Run with the least privilege that's practical (§4.3, §6.4).
* Audit log of control actions (who started/stopped what, when).
* Rate-limit control actions. Debounce start/stop (an operation takes seconds to minutes).

---

## 12. Open decisions for the owner (don't guess, ask)
1. FireDaemon vs. Servy long term. The panel must support **both**; the active manager can differ per service.
2. Which privilege model (§6.4).
3. Exact allowlist (is Sahara in or out?).
4. Who may see personal data in logs.
5. Hosting/exposure of the panel (public vs. VPN/IP-restricted), port and certificate.

---

## 13. Package contents
```
README.md                               this document
config/panel-config.example.yaml        illustrative config: allowlist, managers, grouping, log rules
reference/firedaemon-cli-help.txt       FireDaemon.exe --help (verbatim)
reference/Stop-ArmaGracefully.ps1       Servy pre-stop hook installed on the host (for understanding stop semantics)
samples/expected-inference.json         expected inference results per TSS service (test vectors)
samples/scm/                            Win32_Service records, inventory, FireDaemon runtime registry
samples/firedaemon/                     CLI outputs + redacted XML exports (TSS Combat, TSS-HC1, Sahara)
samples/servy/                          CLI outputs, redacted JSON export, wrapper/hook/stderr logs, event log
samples/arma/                           RPT excerpts (server, HC, running tail), anonymized console log,
                                        parameter/mod file excerpts, server.cfg relevant keys, profile dir listings
```
Redaction markers: `***REDACTED***` (secrets), `Player<n>` / `76561190000000001` / `203.0.113.10` (anonymized personal data). `76561197960265728` in Servy's `stderr.log` is Steam's generic base ID, not a person.
