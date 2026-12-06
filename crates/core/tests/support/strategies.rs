//! Shared proptest strategies. Included with `#[path = "support/strategies.rs"] mod strategies;`.

use proptest::prelude::*;

/// Bytes made of RPT-like pieces: stamps, line ends, BOMs, continuations, script-error parts.
pub fn log_bytes() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        Just(" 0:00:01 ".to_owned()),
        Just("23:59:58 ".to_owned()),
        Just("2026/12/05,  0:42:00 ".to_owned()),
        Just("\r\n".to_owned()),
        Just("\n".to_owned()),
        Just("\r".to_owned()),
        Just("\u{feff}".to_owned()),
        Just("➥ Context".to_owned()),
        Just("Error in expression <".to_owned()),
        Just("  Error position: <".to_owned()),
        Just("  Error ".to_owned()),
        Just("File C:\\x.sqf..., line 3".to_owned()),
        Just(">".to_owned()),
        Just("-password=x".to_owned()),
        Just("password =".to_owned()),
        "[a-z ]{0,8}",
    ];
    proptest::collection::vec(piece, 0..60).prop_map(|p| p.concat().into_bytes())
}
