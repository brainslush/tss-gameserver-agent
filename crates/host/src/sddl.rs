//! Reading a security descriptor in SDDL form: who besides the expected accounts may read
//! or change a file, or give themselves the right to.

/// What is reported when a security descriptor has no DACL at all (everyone has access).
const NO_DACL: &str = "Everyone (no DACL)";

/// ACE types that cannot grant access: deny, audit, alarm, label, resource attribute,
/// scoped policy, trust label and access filter ACEs. Every other type, an unknown one
/// included, is taken as an allow ACE.
const NON_GRANTING_TYPES: &[&str] = &[
    "D", "OD", "XD", "AU", "AL", "OU", "OL", "XU", "ML", "RA", "SP", "TL", "FL",
];

/// Rights that read the file's data (`FILE_READ_DATA`, `GENERIC_READ`, `GENERIC_ALL`) or
/// let the holder grant themselves that (`WRITE_DAC`, `WRITE_OWNER`).
const READ_BITS: u32 = 0x1 | 0x8000_0000 | 0x1000_0000 | 0x4_0000 | 0x8_0000;

/// Rights that change the file or its descriptor: write data, append, write EA, delete
/// child, write attributes, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE` and
/// `GENERIC_ALL`.
const WRITE_BITS: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x4000_0000 | 0x1000_0000;

/// The trustees (SID strings or SDDL aliases, as written) outside `allowed` that can read
/// the file or give themselves read access: those of allow ACEs with read, `WRITE_DAC` or
/// `WRITE_OWNER` rights, and the owner (`owner <sid>`, if `O:` is present), who may always
/// change the DACL. Each is listed once, in order.
///
/// Anything that can't be understood counts as readable: an ACE that doesn't parse is
/// reported by its text, an ACE of an unknown type counts as an allow ACE, and an unknown
/// rights code is treated as read access.
///
/// Inherit-only ACEs (flags with `IO`) are skipped: they grant nothing on the object itself,
/// only on children created below it.
#[must_use]
pub fn readers_outside(dacl_sddl: &str, allowed: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(owner) = owner(dacl_sddl)
        && !allowed.contains(&owner)
    {
        out.push(format!("owner {owner}"));
    }
    holders_outside(dacl_sddl, allowed, READ_BITS, out)
}

/// The trustees (as written) outside `allowed` that can change the file or its descriptor:
/// those of allow ACEs with write, append, write EA or attributes, delete, delete child,
/// `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE` or `GENERIC_ALL` rights. Each is listed
/// once, in order. The owner is not reported. Inherit-only ACEs (flags with `IO`) are
/// skipped, as they grant nothing on the object itself.
///
/// As in [`readers_outside`], anything that can't be understood counts as a writer, and a
/// missing or null DACL is reported.
#[must_use]
pub fn writers_outside(dacl_sddl: &str, allowed: &[&str]) -> Vec<String> {
    holders_outside(dacl_sddl, allowed, WRITE_BITS, Vec::new())
}

/// Appends to `out` the trustees outside `allowed` that hold any of `bits` through an ACE
/// not of a [`NON_GRANTING_TYPES`] type and not inherit-only (`IO`); `[NO_DACL]` instead
/// when there is no DACL.
fn holders_outside(
    dacl_sddl: &str,
    allowed: &[&str],
    bits: u32,
    mut out: Vec<String>,
) -> Vec<String> {
    let Some(start) = dacl_sddl.find("D:") else {
        return vec![NO_DACL.to_owned()];
    };
    let dacl = &dacl_sddl[start + 2..];
    let flags_end = dacl.find('(').unwrap_or(dacl.len());
    if dacl[..flags_end].contains("NO_ACCESS_CONTROL") {
        return vec![NO_DACL.to_owned()];
    }
    for ace in aces(&dacl[flags_end..]) {
        let holder = match ace.split(';').collect::<Vec<_>>().as_slice() {
            [kind, flags, rights, _object, _inherit, sid, ..] => (!NON_GRANTING_TYPES
                .contains(kind)
                && !flag_set(flags).contains("IO")
                && grants(rights, bits))
            .then(|| (*sid).to_owned()),
            _ => Some(format!("unparsed ACE ({ace})")),
        };
        if let Some(holder) = holder
            && !allowed.contains(&holder.as_str())
            && !out.contains(&holder)
        {
            out.push(holder);
        }
    }
    out
}

/// The owner of an SDDL string starting with `O:`, up to the next section.
fn owner(sddl: &str) -> Option<&str> {
    let rest = sddl.strip_prefix("O:")?;
    let end = ["G:", "D:", "S:"]
        .iter()
        .filter_map(|section| rest.find(section))
        .min()
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The parenthesised ACEs at the start of `s`, without their outer parentheses. Stops at
/// the first character outside an ACE (the next section, e.g. `S:`).
fn aces(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut open = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    open = i + 1;
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(&s[open..i]);
                }
            }
            _ if depth == 0 => break,
            _ => {}
        }
    }
    out
}

/// Whether `rights` (hex or two-letter codes) hold any of `bits`; `true` when not understood.
fn grants(rights: &str, bits: u32) -> bool {
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).map_or(true, |mask| mask & bits != 0);
    }
    if !rights.is_ascii() || !rights.len().is_multiple_of(2) {
        return true;
    }
    (0..rights.len())
        .step_by(2)
        .any(|i| code_mask(&rights[i..i + 2]).is_none_or(|mask| mask & bits != 0))
}

fn code_mask(code: &str) -> Option<u32> {
    Some(match code {
        "GA" => 0x1000_0000,
        "GR" => 0x8000_0000,
        "GW" => 0x4000_0000,
        "GX" => 0x2000_0000,
        "RC" => 0x2_0000,
        "SD" => 0x1_0000,
        "WD" => 0x4_0000,
        "WO" => 0x8_0000,
        // `NR`/`NW`/`NX` are the mandatory-label rights (only in label ACEs).
        "CC" | "NR" => 0x1,
        "DC" | "NW" => 0x2,
        "LC" | "NX" => 0x4,
        "SW" => 0x8,
        "RP" => 0x10,
        "WP" => 0x20,
        "DT" => 0x40,
        "LO" => 0x80,
        "CR" => 0x100,
        "FA" => 0x1F_01FF,
        "FR" => 0x12_0089,
        "FW" => 0x12_0116,
        "FX" => 0x12_00A0,
        "KA" => 0xF_003F,
        "KR" | "KX" => 0x2_0019,
        "KW" => 0x2_0006,
        _ => return None,
    })
}

/// The ACE `agent discover` gives the agent's account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentAce {
    /// On a service: query config and status, start, stop, interrogate (`0xb5`).
    Service,
    /// On a profiles folder: read and list, inherited by everything below (`0x120089`).
    Folder,
}

impl AgentAce {
    fn mask(self) -> u32 {
        match self {
            Self::Service => 0xB5,
            Self::Folder => 0x12_0089,
        }
    }

    fn flags(self) -> &'static str {
        match self {
            Self::Service => "",
            Self::Folder => "OICI",
        }
    }

    fn text(self, sid: &str) -> String {
        format!("(A;{};{:#x};;;{sid})", self.flags(), self.mask())
    }
}

/// What [`edit_dacl`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaclEdit {
    /// The new DACL (`D:…`), or `None` when nothing changes.
    pub dacl: Option<String>,
    /// The SID's explicit ACEs left alone (deny, object, callback, …), as written.
    pub kept: Vec<String>,
}

/// Makes the explicit plain allow ACEs for `sid` in `dacl` (a `D:` part: flags, then ACEs)
/// exactly `want`: none, or one of that kind. Every other ACE, the SID's deny, object and
/// inherited ACEs included, and the DACL flags stay as they are. A new ACE goes before the
/// first inherited one. SIDs compare ignoring case; rights by mask; flags as a set.
///
/// # Errors
/// When `dacl` is not a `D:` part made only of balanced ACEs.
pub fn edit_dacl(dacl: &str, sid: &str, want: Option<AgentAce>) -> Result<DaclEdit, String> {
    let body = dacl.strip_prefix("D:").ok_or("not a DACL (no D:)")?;
    let flags_end = body.find('(').unwrap_or(body.len());
    let (flags, list) = body.split_at(flags_end);
    let all = aces(list);
    if all.iter().map(|a| a.len() + 2).sum::<usize>() != list.len() {
        return Err("the DACL's ACEs are not balanced".to_owned());
    }
    let fields = |ace: &str| ace.split(';').map(str::to_owned).collect::<Vec<_>>();
    let for_sid = |f: &[String]| f.get(5).is_some_and(|s| s.eq_ignore_ascii_case(sid));
    let inherited = |f: &[String]| flag_set(f.get(1).map_or("", String::as_str)).contains("ID");
    let mut kept = Vec::new();
    let mut ours = Vec::new();
    let mut rest: Vec<&str> = Vec::new();
    for ace in &all {
        let f = fields(ace);
        if for_sid(&f) && !inherited(&f) {
            if f[0] == "A" && f.len() == 6 {
                ours.push(f);
                continue;
            }
            kept.push(format!("({ace})"));
        }
        rest.push(ace);
    }
    let unchanged = match want {
        None => ours.is_empty(),
        Some(w) => {
            matches!(&ours[..], [f] if f[3].is_empty() && f[4].is_empty()
                && flag_set(&f[1]) == flag_set(w.flags())
                && rights_mask(&f[2]) == Some(w.mask()))
        }
    };
    if unchanged {
        return Ok(DaclEdit { dacl: None, kept });
    }
    let mut out: Vec<String> = rest.iter().map(|a| format!("({a})")).collect();
    if let Some(w) = want {
        let at = rest
            .iter()
            .position(|a| inherited(&fields(a)))
            .unwrap_or(rest.len());
        out.insert(at, w.text(sid));
    }
    Ok(DaclEdit {
        dacl: Some(format!("D:{flags}{}", out.concat())),
        kept,
    })
}

/// ACE flags (`OICIID`) as a set of two-letter codes.
fn flag_set(flags: &str) -> std::collections::BTreeSet<&str> {
    (0..flags.len() / 2)
        .filter_map(|i| flags.get(i * 2..i * 2 + 2))
        .collect()
}

/// An ACE's rights as a mask: hex, decimal, or two-letter codes; `None` if not understood.
fn rights_mask(rights: &str) -> Option<u32> {
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !rights.is_empty() && rights.bytes().all(|b| b.is_ascii_digit()) {
        return rights.parse().ok();
    }
    if !rights.is_ascii() || !rights.len().is_multiple_of(2) {
        return None;
    }
    (0..rights.len())
        .step_by(2)
        .try_fold(0, |mask, i| Some(mask | code_mask(&rights[i..i + 2])?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const SID: &str = "S-1-5-80-1-2-3-4-5";

    fn edit(dacl: &str, want: Option<AgentAce>) -> DaclEdit {
        edit_dacl(dacl, SID, want).unwrap()
    }

    #[test]
    fn grant_is_added_after_explicit_aces() {
        assert_eq!(
            edit(
                "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;RP;;;IU)",
                Some(AgentAce::Service)
            )
            .dacl
            .as_deref(),
            Some("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;RP;;;IU)(A;;0xb5;;;S-1-5-80-1-2-3-4-5)")
        );
    }

    #[test]
    fn folder_grant_goes_before_inherited() {
        assert_eq!(
            edit("D:AI(A;;FA;;;BA)(A;OICIID;FA;;;SY)", Some(AgentAce::Folder))
                .dacl
                .as_deref(),
            Some("D:AI(A;;FA;;;BA)(A;OICI;0x120089;;;S-1-5-80-1-2-3-4-5)(A;OICIID;FA;;;SY)")
        );
    }

    #[test]
    fn letters_and_flag_order_are_still_ours() {
        assert_eq!(
            edit(
                "D:(A;;CCLCRPWPLO;;;s-1-5-80-1-2-3-4-5)",
                Some(AgentAce::Service)
            ),
            DaclEdit {
                dacl: None,
                kept: vec![]
            }
        );
        assert_eq!(
            edit("D:(A;CIOI;FR;;;S-1-5-80-1-2-3-4-5)", Some(AgentAce::Folder)),
            DaclEdit {
                dacl: None,
                kept: vec![]
            }
        );
    }

    #[test]
    fn wrong_mask_is_replaced() {
        assert_eq!(
            edit(
                "D:(A;;0xff;;;S-1-5-80-1-2-3-4-5)(A;;FA;;;SY)",
                Some(AgentAce::Service)
            )
            .dacl
            .as_deref(),
            Some("D:(A;;FA;;;SY)(A;;0xb5;;;S-1-5-80-1-2-3-4-5)")
        );
    }

    #[test]
    fn duplicates_collapse_to_one() {
        assert_eq!(
            edit(
                "D:(A;;0xb5;;;S-1-5-80-1-2-3-4-5)(A;;0xb5;;;S-1-5-80-1-2-3-4-5)",
                Some(AgentAce::Service)
            )
            .dacl
            .as_deref(),
            Some("D:(A;;0xb5;;;S-1-5-80-1-2-3-4-5)")
        );
    }

    #[test]
    fn revoke_removes_only_ours() {
        assert_eq!(
            edit(
                "D:P(A;;FA;;;SY)(A;OICI;FR;;;S-1-5-80-1-2-3-4-5)(A;OICIID;FR;;;S-1-5-80-1-2-3-4-5)",
                None
            )
            .dacl
            .as_deref(),
            Some("D:P(A;;FA;;;SY)(A;OICIID;FR;;;S-1-5-80-1-2-3-4-5)")
        );
        assert_eq!(
            edit("D:(A;;FA;;;SY)", None),
            DaclEdit {
                dacl: None,
                kept: vec![]
            }
        );
    }

    #[test]
    fn deny_for_the_sid_is_kept_and_reported() {
        assert_eq!(
            edit(
                "D:(D;;RP;;;S-1-5-80-1-2-3-4-5)(A;;FA;;;SY)",
                Some(AgentAce::Service)
            ),
            DaclEdit {
                dacl: Some(
                    "D:(D;;RP;;;S-1-5-80-1-2-3-4-5)(A;;FA;;;SY)(A;;0xb5;;;S-1-5-80-1-2-3-4-5)"
                        .into()
                ),
                kept: vec!["(D;;RP;;;S-1-5-80-1-2-3-4-5)".into()],
            }
        );
    }

    #[test]
    fn object_ace_for_the_sid_is_kept() {
        let ace = "(OA;;RP;bf967aba-0de6-11d0-a285-00aa003049e2;;S-1-5-80-1-2-3-4-5)";
        assert_eq!(
            edit(&format!("D:{ace}"), None),
            DaclEdit {
                dacl: None,
                kept: vec![ace.into()]
            }
        );
    }

    #[test]
    fn malformed_dacls_are_errors() {
        assert!(edit_dacl("O:BA", SID, None).is_err());
        assert!(edit_dacl("D:(A;;FA;;;SY", SID, None).is_err());
        assert!(edit_dacl("D:(A;;FA;;;SY)x", SID, None).is_err());
    }

    fn ace() -> impl Strategy<Value = String> {
        (
            prop::sample::select(vec!["A", "D", "OA"]),
            prop::sample::select(vec!["", "OICI", "ID", "CIOIID"]),
            prop::sample::select(vec!["FA", "0xb5", "CCLCRPWPLO", "FR", "0x120089"]),
            prop::sample::select(vec![SID, "SY", "BA", "S-1-5-80-9"]),
        )
            .prop_map(|(kind, flags, rights, sid)| {
                let object = if kind == "OA" {
                    "bf967aba-0de6-11d0-a285-00aa003049e2"
                } else {
                    ""
                };
                format!("({kind};{flags};{rights};{object};;{sid})")
            })
    }

    fn dacl() -> impl Strategy<Value = String> {
        (
            prop::sample::select(vec!["", "P", "AI", "PAI"]),
            prop::collection::vec(ace(), 0..8),
        )
            .prop_map(|(flags, aces)| format!("D:{flags}{}", aces.concat()))
    }

    fn want() -> impl Strategy<Value = Option<AgentAce>> {
        prop::sample::select(vec![None, Some(AgentAce::Service), Some(AgentAce::Folder)])
    }

    fn foreign(dacl: &str) -> Vec<String> {
        aces(&dacl[dacl.find('(').unwrap_or(dacl.len())..])
            .into_iter()
            .filter(|a| !a.to_ascii_uppercase().ends_with(SID))
            .map(str::to_owned)
            .collect()
    }

    proptest! {
        #[test]
        fn edit_never_panics(text in ".{0,80}", want in want()) {
            let _ = edit_dacl(&text, SID, want);
        }

        #[test]
        fn edit_is_idempotent(dacl in dacl(), want in want()) {
            let once = edit_dacl(&dacl, SID, want).unwrap();
            let after = once.dacl.unwrap_or(dacl);
            prop_assert_eq!(edit_dacl(&after, SID, want).unwrap().dacl, None);
        }

        #[test]
        fn edit_keeps_foreign_aces(dacl in dacl(), want in want()) {
            let out = edit_dacl(&dacl, SID, want).unwrap().dacl.unwrap_or_else(|| dacl.clone());
            prop_assert_eq!(foreign(&out), foreign(&dacl));
        }
    }

    const OURS: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-80-1-2-3-4-5)";
    const ALLOWED: &[&str] = &["SY", "BA", "S-1-5-80-1-2-3-4-5"];

    fn with(ace: &str) -> String {
        format!("{OURS}{ace}")
    }

    #[test]
    fn our_dacl_is_clean() {
        assert_eq!(readers_outside(OURS, ALLOWED), Vec::<String>::new());
    }

    #[test]
    fn users_read_is_reported() {
        assert_eq!(readers_outside(&with("(A;;FR;;;BU)"), ALLOWED), ["BU"]);
    }

    #[test]
    fn hex_read_mask_is_reported() {
        assert_eq!(
            readers_outside(&with("(A;;0x120089;;;WD)"), ALLOWED),
            ["WD"]
        );
    }

    #[test]
    fn write_only_is_ignored() {
        assert_eq!(
            readers_outside(&with("(A;;FW;;;BU)"), ALLOWED),
            Vec::<String>::new()
        );
    }

    #[test]
    fn deny_aces_are_ignored() {
        assert_eq!(
            readers_outside(&with("(D;;FA;;;BU)"), ALLOWED),
            Vec::<String>::new()
        );
    }

    #[test]
    fn inherited_flags_are_parsed() {
        assert_eq!(
            readers_outside(&with("(A;OICIID;FA;;;BU)"), ALLOWED),
            ["BU"]
        );
    }

    #[test]
    fn null_dacl_is_reported() {
        assert_eq!(readers_outside("D:NO_ACCESS_CONTROL", ALLOWED).len(), 1);
        assert_eq!(readers_outside("O:BA", ALLOWED).len(), 1);
    }

    #[test]
    fn write_dac_is_reported() {
        assert_eq!(readers_outside(&with("(A;;WD;;;BU)"), ALLOWED), ["BU"]);
    }

    #[test]
    fn write_owner_hex_is_reported() {
        assert_eq!(readers_outside(&with("(A;;0x80000;;;BU)"), ALLOWED), ["BU"]);
    }

    #[test]
    fn foreign_owner_is_reported() {
        let sddl = format!("O:S-1-5-21-1-2-3-1001{OURS}");
        assert_eq!(
            readers_outside(&sddl, ALLOWED),
            ["owner S-1-5-21-1-2-3-1001"]
        );
    }

    #[test]
    fn allowed_owner_is_fine() {
        let sddl = format!("O:BA{OURS}");
        assert_eq!(readers_outside(&sddl, ALLOWED), Vec::<String>::new());
    }

    #[test]
    fn unknown_allow_type_counts_as_reader() {
        // A callback ACE with a condition, and a type this code doesn't know.
        assert_eq!(
            readers_outside(
                &with("(XA;;FR;;;BU;(WIN://SYSAPPID Contains \"x\"))"),
                ALLOWED
            ),
            ["BU"]
        );
        assert_eq!(readers_outside(&with("(QQ;;FR;;;WD)"), ALLOWED), ["WD"]);
        // Known non-allow types still grant nothing.
        assert_eq!(
            readers_outside(&with("(AU;SA;FA;;;BU)(ML;;NW;;;HI)(XD;;FA;;;WD)"), ALLOWED),
            Vec::<String>::new()
        );
    }

    #[test]
    fn writers_outside_finds_users_write() {
        assert_eq!(
            writers_outside("D:P(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;BU)", &["SY"]),
            ["BU"]
        );
    }

    #[test]
    fn writers_outside_ignores_read_execute() {
        assert_eq!(
            writers_outside("D:P(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)", &["SY"]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn writers_outside_reads_codes() {
        for rights in [
            "FA", "FW", "GA", "GW", "WD", "WO", "SD", "DC", "0x2", "0x10000",
        ] {
            assert_eq!(
                writers_outside(&format!("D:(A;;{rights};;;BU)"), &[]),
                ["BU"],
                "{rights}"
            );
        }
        for rights in ["FR", "FX", "GR", "GX", "RC", "0x120089"] {
            assert_eq!(
                writers_outside(&format!("D:(A;;{rights};;;BU)"), &[]),
                Vec::<String>::new(),
                "{rights}"
            );
        }
    }

    #[test]
    fn writers_outside_skips_deny_and_reports_unknown() {
        assert_eq!(
            writers_outside("D:(D;;FA;;;BU)(A;;ZZ;;;WD)(QQ;;FW;;;AU)", &[]),
            ["WD", "AU"]
        );
        assert_eq!(writers_outside("D:NO_ACCESS_CONTROL", &[]).len(), 1);
    }

    /// A Program Files subdirectory's DACL from a fresh Windows install: everything inherited,
    /// the `IO` (inherit-only) ACEs granting nothing on the folder itself.
    const PROGRAM_FILES_SUBDIR: &str = "D:(A;OICIIOID;GA;;;CO)(A;OICIID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;CIID;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;CIIOID;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;OICIID;0x1200a9;;;AC)(A;OICIIOID;GXGR;;;AC)";
    const PROGRAM_FILES_WRITERS: &[&str] = &[
        "BA",
        "SY",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];

    #[test]
    fn writers_outside_skips_inherit_only_aces() {
        assert_eq!(
            writers_outside(PROGRAM_FILES_SUBDIR, PROGRAM_FILES_WRITERS),
            Vec::<String>::new()
        );
    }

    #[test]
    fn writers_outside_reports_an_added_users_write() {
        assert_eq!(
            writers_outside(
                &format!("{PROGRAM_FILES_SUBDIR}(A;OICI;0x1301bf;;;BU)"),
                PROGRAM_FILES_WRITERS
            ),
            ["BU"]
        );
    }

    proptest! {
        #[test]
        fn never_panics(s in ".{0,200}") {
            let _ = readers_outside(&s, ALLOWED);
            let _ = writers_outside(&s, ALLOWED);
        }
    }
}
