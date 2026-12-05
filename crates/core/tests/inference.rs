//! Log-path inference and instance grouping against the host fixtures.
#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::collections::BTreeMap;
use std::path::Path;

use agent_core::Config;
use agent_core::config::WinPath;
use agent_core::firedaemon_xml::{self, FireDaemonService};
use agent_core::grouping::{GroupWarning, group};
use agent_core::inference::{InferError, Inferred, Role, infer};
use agent_core::server_cfg::TimeStampFormat;
use agent_protocol::{InstanceId, ServiceId};
use proptest::prelude::*;
use serde_json::Value;

const BASE: &str = r"C:\Games\Arma3\A3MasterTSS";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(Path::new("../../fixtures").join(name)).unwrap()
}

/// A fixture without its `#` comment lines.
fn host_file(name: &str) -> String {
    fixture(name)
        .split_inclusive('\n')
        .filter(|l| !l.starts_with('#'))
        .collect()
}

fn files() -> BTreeMap<String, String> {
    [
        (
            r"Servers\Combat\parameters.cfg",
            "arma/Combat_parameters.cfg.excerpt",
        ),
        (
            r"Servers\Combat\server.cfg",
            "arma/Combat_server.cfg.relevant-keys",
        ),
        (r"Servers\hc1\mods.cfg", "arma/hc1_mods.cfg.excerpt"),
    ]
    .into_iter()
    .map(|(path, f)| (format!(r"{BASE}\{path}").to_ascii_lowercase(), host_file(f)))
    .collect()
}

fn reader(files: &BTreeMap<String, String>) -> impl Fn(&WinPath) -> Result<String, String> + '_ {
    |p: &WinPath| {
        files
            .get(&p.as_str().to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| "missing".to_owned())
    }
}

fn path(p: &str) -> WinPath {
    WinPath::parse(p).unwrap()
}

fn service(name: &str, parameters: &str) -> FireDaemonService {
    FireDaemonService::new(
        ServiceId::try_from(name).unwrap(),
        path(&format!(r"{BASE}\arma3server_x64.exe")),
        path(BASE),
        parameters.to_owned(),
    )
}

fn infer_with(parameters: &str) -> Result<Inferred, InferError> {
    let files = files();
    infer(&service("X", parameters), &reader(&files))
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("{key}"))
}

fn port(v: &Value, key: &str) -> u16 {
    u16::try_from(v[key].as_u64().unwrap()).unwrap()
}

#[test]
fn expected_inference_matches() {
    let expected: Value = serde_json::from_str(&fixture("expected-inference.json")).unwrap();
    let files = files();
    let mut inferred = Vec::new();
    for case in expected["services"].as_array().unwrap() {
        let name = text(case, "service");
        let input = &case["input"];
        let fd = FireDaemonService::new(
            ServiceId::try_from(name).unwrap(),
            path(text(input, "executable")),
            path(text(input, "workingDir")),
            text(input, "parameters").to_owned(),
        );
        let got = infer(&fd, &reader(&files)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = &case["expected"];
        assert_eq!(got.par_file, Some(path(text(want, "parFile"))), "{name}");
        assert_eq!(got.profiles_dir, path(text(want, "profilesDir")), "{name}");
        assert!(
            format!("{}\\{}", got.profiles_dir, got.rpt_glob)
                .eq_ignore_ascii_case(text(want, "rptGlob")),
            "{name}"
        );
        match (&got.role, text(want, "role")) {
            (
                Role::Server {
                    game_port,
                    query_port,
                    console_log,
                    server_cfg,
                    time_stamp_format,
                },
                "server",
            ) => {
                assert_eq!(*game_port, port(want, "gamePort"));
                assert_eq!(*query_port, port(want, "steamQueryPort"));
                assert_eq!(server_cfg.as_ref(), Some(&path(text(want, "serverCfg"))));
                assert!(
                    format!("{}\\{}", got.profiles_dir, console_log.as_deref().unwrap())
                        .eq_ignore_ascii_case(text(want, "consoleLogPattern"))
                );
                assert_eq!(text(want, "timeStampFormat"), "full");
                assert_eq!(*time_stamp_format, TimeStampFormat::Full);
            }
            (
                Role::HeadlessClient {
                    name: hc_name,
                    connect_host,
                    connect_port,
                },
                "headless-client",
            ) => {
                assert_eq!(hc_name.as_deref(), Some(text(want, "hcName")));
                assert_eq!(connect_host, text(&want["connectsTo"], "host"));
                assert_eq!(*connect_port, port(&want["connectsTo"], "port"));
                assert!(want["consoleLogPattern"].is_null());
            }
            (role, want) => panic!("{name}: got {role:?}, want {want}"),
        }
        inferred.push((got, text(want, "instance").to_owned()));
    }
    let config = Config::load(Path::new("../../fixtures/config")).unwrap();
    let only: Vec<Inferred> = inferred.iter().map(|(i, _)| i.clone()).collect();
    let grouping = group(&only, config.instances());
    assert_eq!(grouping.warnings, vec![]);
    for (got, instance) in &inferred {
        let g = &grouping.instances[&InstanceId::try_from(instance.as_str()).unwrap()];
        assert!(
            g.server == got.service || g.headless.contains(&got.service),
            "{}",
            got.service.as_str()
        );
    }
}

#[test]
fn fixture_exports_infer() {
    let files = files();
    for (export, dir) in [
        (
            "firedaemon/export-TSS_Combat_Server.xml",
            r"Servers\CombatProfile",
        ),
        ("firedaemon/export-TSS-HC1.xml", r"Servers\hc1"),
    ] {
        let fd = firedaemon_xml::parse(&fixture(export)).unwrap();
        let got = infer(&fd, &reader(&files)).unwrap();
        assert_eq!(got.profiles_dir, path(&format!(r"{BASE}\{dir}")));
    }
}

#[test]
fn cmdline_wins_over_par_file() {
    let mut files = files();
    files.insert(
        format!(r"{BASE}\p.cfg").to_ascii_lowercase(),
        "-port=2330\r\n".into(),
    );
    let got = infer(
        &service("X", "-port=2400 -par=p.cfg -profiles=P"),
        &reader(&files),
    )
    .unwrap();
    assert!(matches!(
        got.role,
        Role::Server {
            game_port: 2400,
            ..
        }
    ));
}

#[test]
fn defaults_without_port_and_config() {
    let got = infer_with("-profiles=P").unwrap();
    assert_eq!(got.par_file, None);
    let Role::Server {
        game_port,
        query_port,
        console_log,
        server_cfg,
        time_stamp_format,
    } = got.role
    else {
        panic!("not a server");
    };
    assert_eq!((game_port, query_port), (2302, 2303));
    assert_eq!((console_log, server_cfg), (None, None));
    assert_eq!(time_stamp_format, TimeStampFormat::Short);
}

#[test]
fn missing_profiles_is_an_error() {
    assert!(matches!(
        infer_with("-port=2330"),
        Err(InferError::NoProfiles)
    ));
}

#[test]
fn password_never_leaks() {
    let params =
        r#"-client -name=hc9 -password="p\"w d\\" -connect=127.0.0.1:2330 -profiles=Servers\hc9"#;
    let got = infer_with(params).unwrap();
    assert!(matches!(
        got.role,
        Role::HeadlessClient {
            connect_port: 2330,
            ..
        }
    ));
    assert_eq!(got.profiles_dir, path(&format!(r"{BASE}\Servers\hc9")));
    let shown = format!("{got:?}");
    assert!(!shown.contains("p\"w") && !shown.contains("pw d") && !shown.contains("w d"));
    for bad in [
        r#"-client -password="p\"w d\\" -connect=h:notaport -profiles=P"#,
        r#"-password="p\"w d\\" -port=nope -profiles=P"#,
        r#"-password="p\"w d\\""#,
    ] {
        let err = infer_with(bad).unwrap_err();
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("w d"), "{shown}");
    }
}

#[test]
fn quoted_profiles_with_spaces() {
    let got = infer_with(r#"-profiles="Servers\My Profile""#).unwrap();
    assert_eq!(
        got.profiles_dir,
        path(&format!(r"{BASE}\Servers\My Profile"))
    );
}

#[test]
fn unreadable_par_file_names_the_path() {
    let denied = |_: &WinPath| Err::<String, String>("denied".into());
    let err = infer(&service("X", r"-par=Servers\x.cfg -profiles=P"), &denied).unwrap_err();
    match err {
        InferError::Read { path: p, .. } => assert_eq!(p, format!(r"{BASE}\Servers\x.cfg")),
        other => panic!("{other:?}"),
    }
}

fn server(name: &str, port: u16) -> Inferred {
    let mut i = infer_with(&format!("-port={port} -profiles=P")).unwrap();
    i.service = ServiceId::try_from(name).unwrap();
    i
}

fn hc(name: &str, port: u16) -> Inferred {
    let mut i = infer_with(&format!("-client -connect=127.0.0.1:{port} -profiles=P")).unwrap();
    i.service = ServiceId::try_from(name).unwrap();
    i
}

fn sid(name: &str) -> ServiceId {
    ServiceId::try_from(name).unwrap()
}

fn iid(name: &str) -> InstanceId {
    InstanceId::try_from(name).unwrap()
}

#[test]
fn config_instance_wins() {
    let config = Config::parse(
        "site_url = \"https://x.de\"\n[allowlist]\nmatch = \"glob\"\ninclude = [\"*\"]\n[instances.x]\nlabel = \"X\"\nserver = \"A\"\nheadless = [\"B\"]\n",
        None,
    )
    .unwrap();
    let grouping = group(
        &[server("A", 2400), server("C", 2330), hc("B", 2330)],
        config.instances(),
    );
    assert_eq!(grouping.instances[&iid("x")].headless, vec![sid("B")]);
    assert_eq!(
        grouping.instances[&iid("c")].headless,
        Vec::<ServiceId>::new()
    );
}

#[test]
fn inferred_instance_gets_its_hcs() {
    let grouping = group(
        &[
            server("TSS Combat Server", 2330),
            hc("TSS-HC1", 2330),
            hc("TSS-HC2", 2330),
        ],
        &BTreeMap::new(),
    );
    let g = &grouping.instances[&iid("tss-combat-server")];
    assert_eq!(g.server, sid("TSS Combat Server"));
    assert_eq!(g.headless, vec![sid("TSS-HC1"), sid("TSS-HC2")]);
    assert_eq!(grouping.warnings, vec![]);
}

#[test]
fn shared_port_warns() {
    let grouping = group(
        &[server("A", 2330), server("B", 2330), hc("H", 2330)],
        &BTreeMap::new(),
    );
    assert!(grouping.instances.is_empty());
    assert!(matches!(
        &grouping.warnings[..],
        [GroupWarning::SharedPort { port: 2330, .. }]
    ));
    assert!(grouping.warnings[0].to_string().contains("instances"));
}

#[test]
fn orphan_hc_warns() {
    let grouping = group(&[hc("H", 2330)], &BTreeMap::new());
    assert_eq!(
        grouping.warnings,
        vec![GroupWarning::NoServer {
            headless: sid("H"),
            port: 2330
        }]
    );
}

proptest! {
    #[test]
    fn slug_is_lowercase_alnum_and_dashes(name in "[ -~]{1,40}") {
        let slug = agent_core::grouping::slug(&name);
        prop_assert!(!slug.is_empty());
        prop_assert!(slug.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
        prop_assert!(!slug.starts_with('-') && !slug.ends_with('-'));
    }
}

#[test]
fn trailing_backslash_before_quote_does_not_leak() {
    let err = infer_with(r#"-profiles="Servers\hc1\" -port=2400 -password=secret"#).unwrap_err();
    assert!(
        matches!(
            err,
            InferError::BadPath {
                arg: "profiles",
                ..
            }
        ),
        "{err:?}"
    );
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("secret"), "{shown}");
    assert!(shown.contains("quote"), "{shown}");
}

#[test]
fn connect_without_port_uses_the_port_argument() {
    let got = infer_with("-client -connect=127.0.0.1 -port=2330 -profiles=P").unwrap();
    assert!(matches!(
        got.role,
        Role::HeadlessClient { connect_port: 2330, ref connect_host, .. } if connect_host == "127.0.0.1"
    ));
    let got = infer_with("-client -connect=127.0.0.1 -profiles=P").unwrap();
    assert!(matches!(
        got.role,
        Role::HeadlessClient {
            connect_port: 2302,
            ..
        }
    ));
}

#[test]
fn from_inferred_maps_both_roles() {
    use agent_core::config::{Discovered, DiscoveredService};
    let files = files();
    let expected = Discovered::baseline(&fixture("config/discovered.toml")).unwrap();
    for (export, name) in [
        (
            "firedaemon/export-TSS_Combat_Server.xml",
            "TSS Combat Server",
        ),
        ("firedaemon/export-TSS-HC1.xml", "TSS-HC1"),
    ] {
        let fd = firedaemon_xml::parse(&fixture(export)).unwrap();
        let got = infer(&fd, &reader(&files)).unwrap();
        assert_eq!(
            &DiscoveredService::from_inferred(&got),
            &expected.services()[&ServiceId::try_from(name).unwrap()]
        );
    }
}

/// Instances from an `agent.toml` `[instances]` body (allowlist `*`).
fn configured(instances: &str) -> BTreeMap<InstanceId, agent_core::config::Instance> {
    Config::parse(
        &format!(
            "site_url = \"https://x.de\"\n[allowlist]\nmatch = \"glob\"\ninclude = [\"*\"]\n{instances}"
        ),
        None,
    )
    .unwrap()
    .instances()
    .clone()
}

#[test]
fn extra_hc_on_a_configured_port_says_so() {
    let instances = configured(
        "[instances.tss-combat]\nlabel = \"C\"\nserver = \"TSS Combat Server\"\nheadless = [\"TSS-HC1\", \"TSS-HC2\"]\n",
    );
    let grouping = group(
        &[
            server("TSS Combat Server", 2330),
            hc("TSS-HC1", 2330),
            hc("TSS-HC2", 2330),
            hc("TSS-HC3", 2330),
        ],
        &instances,
    );
    assert_eq!(
        grouping.warnings,
        vec![GroupWarning::NotInInstance {
            headless: sid("TSS-HC3"),
            instance: iid("tss-combat"),
            port: 2330
        }]
    );
    assert_eq!(
        grouping.instances[&iid("tss-combat")].headless,
        vec![sid("TSS-HC1"), sid("TSS-HC2")]
    );
    assert!(grouping.warnings[0].to_string().contains("agent.toml"));
}

#[test]
fn colliding_slug_is_reported() {
    // A free fallback id is used, so nothing is dropped.
    let instances = configured("[instances.a-2330]\nlabel = \"S\"\nserver = \"S1\"\n");
    let grouping = group(&[server("A", 2330), server("a!", 2331)], &instances);
    assert!(grouping.instances.contains_key(&iid("a")));
    assert!(grouping.instances.contains_key(&iid("a-2331")));
    assert_eq!(grouping.warnings, vec![]);
    // Both the slug and the fallback are taken: reported, not dropped silently.
    let instances = configured(
        "[instances.x]\nlabel = \"1\"\nserver = \"S1\"\n[instances.x-2400]\nlabel = \"2\"\nserver = \"S2\"\n",
    );
    let grouping = group(&[server("X", 2400)], &instances);
    assert_eq!(
        grouping.warnings,
        vec![GroupWarning::NoInstanceId { server: sid("X") }]
    );
    assert!(grouping.warnings[0].to_string().contains("agent.toml"));
}

#[test]
fn too_long_slug_is_reported() {
    let long = "a".repeat(256);
    let instances = configured(&format!(
        "[instances.{long}]\nlabel = \"L\"\nserver = \"S1\"\n"
    ));
    let grouping = group(&[server(&long, 2400)], &instances);
    assert_eq!(
        grouping.warnings,
        vec![GroupWarning::NoInstanceId { server: sid(&long) }]
    );
}

#[test]
fn empty_profiles_is_no_profiles() {
    assert_eq!(
        infer_with("-profiles= -port=2302").unwrap_err(),
        InferError::NoProfiles
    );
}
