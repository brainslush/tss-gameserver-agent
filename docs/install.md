# Install, update and uninstall

The agent runs as a Windows service named `tss-gameserver-agent`. It dials out to tss-page, opens no port, and runs as the virtual account `NT SERVICE\tss-gameserver-agent`, not as an administrator.

## Prerequisites

- A Windows x64 host with the FireDaemon game services.
- An elevated prompt (Run as administrator) for `install`, `uninstall` and `discover`.
- The release zip `tss-gameserver-agent-<tag>-windows-x64.zip` from the GitHub releases page, and its `.sha256` file. Check the hash before you unpack:
  ```powershell
  (Get-FileHash tss-gameserver-agent-<tag>-windows-x64.zip -Algorithm SHA256).Hash.ToLower()
  ```
  The result must equal the hash in the `.sha256` file. The binary is not signed.
- The site URL of tss-page (`https` only).

No Rust toolchain and no VC++ redistributable are needed.

## Paths

| What | Where |
|---|---|
| Program | `C:\Program Files\tss-gameserver-agent\tss-gameserver-agent.exe` |
| Config dir | `C:\ProgramData\tss-gameserver-agent\` |
| Config | `agent.toml` (yours), `discovered.toml` (written by `discover`) |
| Key | `agent.key` |
| Audit trail | `audit.jsonl` |
| Agent log | `logs\agent.YYYY-MM-DD.log` |

All commands accept `--config-dir DIR`, before or after the command name. Use it only for tests; `install --config-dir DIR` records it in the service's command line.

## First install

1. Unzip the release anywhere, for example into your Downloads folder. It holds `tss-gameserver-agent.exe`, `README.md` and a `docs\` folder with this guide (`install.md`) and `smoke-checklist.md`.
2. In an elevated prompt, in that folder, run:
   ```powershell
   .\tss-gameserver-agent.exe install
   ```
   It copies the program to Program Files, creates and secures the config dir, generates the key if there is none, and creates the service. It does not start the service.
3. The output has the public key line (`ed25519:...`), followed by `new key: paste it into tss-page`. Paste the key into tss-page's setting for the agent. If instead it says `key unchanged`, the host already had a key and tss-page needs nothing.
4. Write `C:\ProgramData\tss-gameserver-agent\agent.toml`. A minimal file:
   ```toml
   site_url = "https://panel.example.invalid"

   [allowlist]
   match = "glob"
   include = ["TSS*"]
   exclude = ["tss-gameserver-agent"]

   [instances.example]
   label = "Example"
   server = "Example Server"
   headless = ["Example-HC1"]
   ```
   Patterns match the service name case-insensitively, so `TSS*` also matches the agent's own service, `tss-gameserver-agent`: exclude it, or `discover` lists it as skipped. `site_url` and `[allowlist]` are required. Unknown keys are rejected. Optional keys: `follow_interval_ms`, `[rate_limits]` (`per_service_per_minute`, `global_per_minute`), `[logs] memory_mib`, `[patterns]` and `[log] level` (`error`, `warn`, `info` or `debug`; default `info`). See `fixtures/config/agent.toml` in the repository for a fuller example.
5. Read what discover would change, then apply it:
   ```powershell
   cd "C:\Program Files\tss-gameserver-agent"
   .\tss-gameserver-agent.exe discover --dry-run
   .\tss-gameserver-agent.exe discover
   ```
   The program is not on `PATH`, so run it as `.\tss-gameserver-agent.exe` from its folder (or the unzip folder), or by its full path.
6. Start the service:
   ```powershell
   sc.exe start tss-gameserver-agent
   ```
   or use the Services console. The panel should show the agent as connected within a few seconds.

Then work through [`smoke-checklist.md`](smoke-checklist.md), next to this file in the zip's `docs\` folder.

## Update

1. Unzip the new release.
2. In an elevated prompt, run `.\tss-gameserver-agent.exe install` from the unzip folder.

`install` finds the existing service, stops it, replaces the program, and starts it again if it was running. The key and `agent.toml` are kept, and the output says `key unchanged`. tss-page sees one clean disconnect and a reconnect.

## Rerun discover

Run `discover` again after a game service is added, removed or renamed, in an elevated prompt:

```powershell
cd "C:\Program Files\tss-gameserver-agent"
.\tss-gameserver-agent.exe discover --dry-run
.\tss-gameserver-agent.exe discover
```

Read the dry run first. The agent reads its config only when it starts, so restart it afterwards to pick up `discovered.toml`:

```powershell
sc.exe stop tss-gameserver-agent
sc.exe start tss-gameserver-agent
```

## Logs

The service writes `C:\ProgramData\tss-gameserver-agent\logs\agent.YYYY-MM-DD.log`, one file per UTC day, the newest 14 kept. Timestamps are UTC, ISO 8601. The default level is `info`; set `[log] level` in `agent.toml` to change it and restart the service. No key, password or `server.cfg` content is logged.

Every reason the agent ends is logged before the process exits.

`tss-gameserver-agent.exe run` is for the foreground. It logs to the terminal only and refuses to start unless the installed service is stopped (`the installed service is running; stop it first (sc.exe stop tss-gameserver-agent)`): two agents with one key would keep replacing each other at tss-page. It also refuses when it can't ask the service manager for the service's state (`can't check whether tss-gameserver-agent is running: …`). With no service installed, it starts.

## Uninstall and purge

```powershell
.\tss-gameserver-agent.exe uninstall
```

run in an elevated prompt from the unzip folder, stops and deletes the service and removes the Program Files folder. It keeps the config dir, the key and the access grants that `discover` made. If you run it from the Program Files copy, that file cannot be deleted while it runs; the message says what to delete by hand. Rerunning `uninstall` is safe.

```powershell
.\tss-gameserver-agent.exe uninstall --purge --dry-run
.\tss-gameserver-agent.exe uninstall --purge
```

additionally revokes the grants `discover` gave the agent's account on the game services and folders, then deletes the config dir (key, config, audit file and logs). Only the agent account's own entries are removed. `--dry-run` prints what would be revoked and deleted and changes nothing. If a revoke fails, the config dir is kept so that `discovered.toml` is there for a rerun. If `discovered.toml` is there but can't be read, the service grants are still revoked but the config dir is kept, and the command fails: fix or restore the file and rerun. If it is missing, the folder grants can't be found; the config dir is deleted anyway, and `icacls <dir> /findsid "NT SERVICE\tss-gameserver-agent" /t` finds leftover folder grants. Uninstalling never touches another service and never stops a game server.

## Exit codes

When the service stops on its own, `sc.exe query tss-gameserver-agent` shows `WIN32_EXIT_CODE` 1066 (a service-specific error) and the code below as `SERVICE_EXIT_CODE`. The reason is in the log file. These codes are the service's; `run` prints the reason and exits with 1.

| Code | Reason | What to do |
|---|---|---|
| 0 | Stopped on request | Nothing |
| 10 | Config error in `agent.toml` or `discovered.toml` | Read the log, fix the file |
| 11 | Key error in `agent.key` | Check that the file exists and that only the service account, SYSTEM and Administrators can read it. See Troubleshooting |
| 12 | The log file cannot be opened | Check the permissions on `C:\ProgramData\tss-gameserver-agent\logs`; rerun `install` to reset them |
| 20 | An internal task died (the monitor or the log registry) | Windows restarts the agent. Read the log for the task and the panic message; report it if it repeats |
| 21 | Runtime error | Read the log |

Recovery: Windows restarts the service after 10 s, 10 s and 60 s, and resets the failure count after one day. A bad config therefore costs one log entry a minute.

## Troubleshooting

- **`install` says to run from an elevated prompt.** Open PowerShell with Run as administrator. `install`, `uninstall` and `discover` all need it.
- **The service stops at once with code 10.** `agent.toml` or `discovered.toml` is invalid. The log names the key or line. Fix it and start the service again.
- **Code 11.** The key is missing, unreadable or readable by others. Rerun `install`: it restores the config dir permissions. If the key is missing, `install` generates a NEW key and prints `new key: paste it into tss-page`; enter that new public key in tss-page, or the agent can't connect. Do not run `keygen --force` unless you mean to replace the identity: tss-page then needs the new public key too.
- **The panel shows the agent offline.** Check `sc.exe query tss-gameserver-agent`, then the newest log file. Check that `site_url` is correct and the page's certificate is valid, and that the key in tss-page matches the public key (`tss-gameserver-agent keygen` refuses to replace an existing key and does not print it again; the one printed by `install` is the one to use).
- **`run` refuses to start.** The installed service is not stopped (running, starting or stopping): stop it first with `sc.exe stop tss-gameserver-agent`. Or the service manager can't be queried (`can't check whether tss-gameserver-agent is running`): check `sc.exe query tss-gameserver-agent` from the same prompt.
- **`install` says the old service is still marked for deletion.** An earlier `uninstall` deleted it, but Windows removes it only once nothing holds it open. Close the Services console (`services.msc`) and any `sc` sessions, then rerun `install`.
- **Only part of the services show in the panel.** Rerun `discover --dry-run`, then check the allowlist in `agent.toml`.
- **A non-admin can change something.** That is a bug; report it. Rerun `install`: it resets the permissions of the config dir and of the service. It does not change the Program Files dir: if others can write there, `install` refuses and names who, and you fix that folder's permissions by hand.
