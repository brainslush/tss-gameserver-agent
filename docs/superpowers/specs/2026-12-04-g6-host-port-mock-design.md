# G6 Host backend port and mock: design (short)

Issue: #6. Parent: `2026-12-04-gameserver-panel-design.md` §7.2 (`host` crate), §8 (mock drives the agent on Linux).

**Intent.** One interface through which the agent touches the host (services, processes, files, ports, A2S), with a mock behind it that behaves like the real host. Control (#9), logs (#10–#12) and `discover` (#8) are built and tested on Linux against the mock; the Windows backend (#7) later fills in the same interface.

**Goals.**
- `HostBackend` trait in `crates/host`: `services()`, `status(&ServiceId)`, `start`, `stop`, `game_process(&ServiceId)`, `udp_port_in_use(u16)`, `list_dir`, `open_shared(path) -> impl Read + Seek`, `a2s_info(addr)`.
- The trait reports raw host facts only: the SCM state (stopped, start pending, running, stop pending), the start mode (disabled or not), the wrapper and game PID, `PathName`. The panel states (Listening, In browser, Online, HC states) are derived in #9 from these facts plus RPT markers and A2S, so the same derivation runs against mock and Windows.
- Blocking (synchronous) methods: the Windows SCM and file APIs block; async callers use `spawn_blocking`.
- `MockHost`:
  - Services from `fixtures/scm/all-managed-services.txt` (all of them, ASG and Servy included, so allowlist filtering is exercised), with their states and start modes.
  - A timeline per service, computed from a clock (no background threads): `start` → start pending → running with a game PID; the server's RPT reaches `Initializing Steam server` after ~50 s and `Connected to Steam servers` ~1 s later (timings from `fixtures/arma/server.rpt.excerpt`); an HC logs `sessionID` ~49 s after start. `stop` → stop pending ~4 s → stopped, PID cleared. Two clocks: the wall clock (realistic) and a manual clock tests advance (fast mode).
  - In-memory files under the real Windows paths (`C:\Games\…`): the profile dirs from `fixtures/arma/profile-dir-listings.txt` and the fixture RPT and console-log content. `start` creates a new `arma3server_x64_<date>_<time>.rpt` whose lines (from the fixture excerpts, re-stamped to the mock clock) appear in step with the timeline. Tests can append to a file (tail) and delete a file while a reader holds it open (the reader keeps working, as with `FILE_SHARE_DELETE`).
  - A fake A2S answering on the server's query port once it's online (map, players, max players), and nothing when stopped.
  - Tests can mark a UDP port as bound by a foreign process.

**Non-goals.** The Windows backend (#7). State derivation, control rules, rate limits (#9). `agent run --mock` wiring: there are no handlers until #9, which wires it. Parsing RPTs (#10).

**Anti-goals.** Tests that sleep in real time or flake on timing. A mock whose facts the real backend can't produce (then #9 would pass on Linux and fail on the host). Mock-only special cases leaking into the trait.

**Approaches.** (A, chosen) Raw SCM facts in the trait, state derivation in #9; (B) the backend returns panel states directly: simpler for #9, but the mock would then fake the very logic #9 needs to test. Timeline: (A, chosen) computed from a clock on each call; (B) background tasks advancing state: real-time sleeps in tests and ordering races. Files: (A, chosen) in-memory; (B) a temp dir on disk: can't model Windows paths or delete-while-open the same way on Linux.

**Left to the builder.** Type and module names, the exact fake A2S values, how the clock is injected, how fixture lines are re-stamped.
