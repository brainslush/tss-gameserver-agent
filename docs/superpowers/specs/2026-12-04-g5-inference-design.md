# G5 Command-line tokenizer and log-path inference: design (short)

Issue: #5. Parent: `2026-12-04-gameserver-panel-design.md` §7.2 (`core`), handoff §8.2 (algorithm) and §10 (grouping).

**Intent.** From how a service is configured (FireDaemon export, the `-par=` file, `server.cfg`), work out what the agent needs: server or headless client, profiles dir and RPT glob, console log, game and query port, and which instance it belongs to. `agent discover` (#8) runs this on the host and writes `discovered.toml`; this issue is the pure, tested part.

**Goals.**
- `cmdline`: split a parameter string with `CommandLineToArgvW` rules (whitespace separates; `"…"` quotes; `2n` backslashes before `"` → `n` backslashes and a quote toggles; `2n+1` → `n` backslashes and a literal `"`; backslashes not before `"` are literal; `""` inside quotes is a literal quote, as in the post-2008 MSVCRT rules). Plus a `quote` function that produces a string the splitter turns back into the same arguments (proptest round trip).
- `parfile`: one argument per line; CRLF or LF; blank lines skipped; each line trimmed and split with the same rules (so `-mod="C:\…\@ace"` is one argument without its quotes).
- `server_cfg`: reads only `logfile` and `timeStampFormat` (`key = value;`, optional quotes, `//` comments, case-insensitive keys). Lines it doesn't understand are skipped. No other key's value is ever kept, so passwords can't leak through the result.
- `firedaemon_xml`: `/Service/Identification@name`, `/Service/Program@executable`, `@workingDir`, `@parameters`, with `roxmltree`. The `parameters` string is consumed by the inference and not kept in the result.
- `inference`: handoff §8.2 steps 1–8. File contents come in through a reader function (`&dyn Fn(&WinPath) -> Result<String, String>`): #8 passes one backed by `HostBackend::open_shared`, tests pass the fixtures. Arguments from the command line and the par file are merged; a name is matched case-insensitively (`-Profiles=` = `-profiles=`); the command line wins over the par file when both set it. Relative paths resolve against `workingDir`; all path comparison ignores ASCII case. Result per service: role (server: game port, query port = game port + 1, console-log pattern `<stem>_<pid>.log` from `logfile`, `timeStampFormat`; headless client: name, connect host and port), profiles dir, RPT glob `<exe stem>_*.rpt`, par file. `-password=` never appears in the result.
- `grouping`: an instance = a server plus the headless clients whose `-connect` port equals its game port. The config's `instances` section wins for every service it names. Without config, the instance id is the server's service name slugged (`TSS Combat Server` → `tss-combat-server`).
- Acceptance: the three in-scope services of `fixtures/expected-inference.json` give exactly the expected values (with the fixture config, instance `tss-combat`); `Servers\WW2server` == `Servers\WW2Server`.

**Decided (owner approved the proposal).**
- No `-profiles=` → an error for that service naming it; no guessed default (never observed). Other services still infer.
- Two servers on one game port and no config entry → neither gets those headless clients; a warning says to add an `instances` entry.
- No `-port=` → 2302 (Arma's default).
- Servy duplicates (handoff §10, migration copies) are not handled: Servy is out of scope.

**Non-goals.** Running FireDaemon or reading files on the host (#8). Writing `discovered.toml` (#8). Picking the current RPT by process start time (#9/#10). Parsing RPT lines (#10).

**Anti-goals.** A password from the parameters or `server.cfg` in any result, error message or log line. A quoting edge case that silently shifts every later argument. Comparing Windows paths case-sensitively.

**Approaches.** File access: (A, chosen) a reader function passed in, keeping `core` pure; (B) two-phase, inference returns the files it needs and is called again with them: same purity, clumsier for #8 and the tests. XML: (A, chosen) `roxmltree` (small, read-only, no unsafe in our code); (B) `quick-xml`: a streaming API, more code for two elements; (C) hand-parsing attributes: fragile with entities and encodings.

**Left to the builder.** Type and error names, how the reader's errors are wrapped, the warning type for grouping, the slug rules beyond lower-case and `-` for runs of non-alphanumerics.
