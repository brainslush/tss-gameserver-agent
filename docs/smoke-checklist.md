# Smoke checklist for the first real install

Do this on the production host after `docs/install.md`, First install. Tick each box only when the expected result holds.

- [ ] **Service account.** `sc.exe qc tss-gameserver-agent` shows `SERVICE_START_NAME : NT SERVICE\tss-gameserver-agent`, start type `AUTO_START (DELAYED)`, and the path `"C:\Program Files\tss-gameserver-agent\tss-gameserver-agent.exe" service`.
- [ ] **Recovery.** `sc.exe qfailure tss-gameserver-agent` shows restarts after 10000, 10000 and 60000 ms, and a reset period of 86400 s.
- [ ] **Running.** After `sc.exe start tss-gameserver-agent`, `sc.exe query tss-gameserver-agent` shows `RUNNING`. The newest file in `C:\ProgramData\tss-gameserver-agent\logs` has an `info` line with a UTC timestamp, and no key or password.
- [ ] **Panel connects.** tss-page shows the agent as connected, with the public key printed by `install`.
- [ ] **Snapshot matches the SCM.** For each allowlisted service, the state in the panel equals `sc.exe query "<service>"`.
- [ ] **Log tail.** Open a log of one game server in the panel. New lines appear within a few seconds of the server writing them.
- [ ] **Stop and start from the panel.** Stop a non-production test instance, wait for Stopped in the panel and in `sc.exe query`, then start it again. The audit file `audit.jsonl` has both entries.
- [ ] **Reboot.** Restart the host. After boot (the service starts delayed), the agent is Running and the panel is connected again without any action.
- [ ] **Update.** Unzip the same or a newer release and run `install` from an elevated prompt. The output says `key unchanged`, the service is Running again, and the panel shows one disconnect and a reconnect (a normal close, not an abnormal one).
- [ ] **Crash recovery.** Kill the agent process in Task Manager. The service is Running again within about 10 s (`sc.exe query`), and the log shows the start.
- [ ] **Process start time source, under `NT SERVICE\tss-gameserver-agent`.** The agent logs nothing about which source it used (a failed `GetProcessTimes` is silent), so compare three times for one running game server. (1) In an elevated PowerShell: `(Get-Process -Name arma3server_x64).StartTime` (add `-Id <pid>` if several run). (2) The start time of the run in the panel. (3) The time in the name of the server's newest RPT in its log directory (`arma3server_x64_YYYY-MM-DD_HH-MM-SS.rpt`, host local time). Then read the answer:
  - The panel matches (1) and differs from (3) by a second or more: the agent reads the start time with `GetProcessTimes` under the service account. Good.
  - The panel matches (3) to the second and differs from (1): `GetProcessTimes` failed (probably access denied for that process), and the RPT name time is the fallback. Also fine: it is accurate to about a second. Note the service and its account on #9.
  - All three agree to the second: this server cannot tell the two apart. Repeat with a server whose RPT was created a few seconds after the process started (a restart with many mods shows it), or accept either result.
  - The panel matches neither: a real bug (time zone or DST handling). Record all three values and the service.
- [ ] **GetProcessTimes on LocalSystem processes** (issue #9). For a game server that runs as LocalSystem, the panel shows a plausible uptime. If it shows none or a wrong value, note which service and what the panel showed, and report it on #9.
- [ ] **Permissions, as a non-admin user.** Each of these must fail with access denied:
  - writing a file in `C:\ProgramData\tss-gameserver-agent\`;
  - overwriting `C:\Program Files\tss-gameserver-agent\tss-gameserver-agent.exe`;
  - `sc.exe stop tss-gameserver-agent`;
  - reading `agent.key`.

  `sc.exe query tss-gameserver-agent` still works.
- [ ] **Exit code visibility.** Optional: put a deliberate typo into `agent.toml` and start the service. It stops with `SERVICE_EXIT_CODE : 10` and the log names the problem. Fix the file and start it again.
- [ ] **Uninstall dry run.** `.\tss-gameserver-agent.exe uninstall --purge --dry-run` (elevated, from the unzip folder) lists what it would revoke and delete, and changes nothing.
