# Generated RPTs

`crates/core/tests/support/generate.rs` builds synthetic server RPTs for the pattern-engine
tests and the throughput benchmark: the startup block of `fixtures/arma/server.rpt.excerpt`
(without its `Error: Bone headcutscene` line), then steady state (networking diagnostics
blocks, `Object N:N not found` lines, player lines) with three interleaved script-error
storms of known size. Timestamps rise across at least one midnight. The output is
deterministic for a seed and is generated in memory; it is never committed to this directory.
