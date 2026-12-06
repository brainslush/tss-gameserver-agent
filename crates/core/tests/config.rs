//! Loading and checking `agent.toml` and `discovered.toml`.
#![expect(
    clippy::unwrap_used,
    reason = "test helpers build IDs from valid literals"
)]

use std::path::Path;
use std::time::Duration;

use agent_core::config::{DiscoveredService, LogLevel, SitePolicy};
use agent_core::patterns::PatternsConfig;
use agent_core::{Config, ConfigError, Problem};
use agent_protocol::ServiceId;

const AGENT: &str = r#"
site_url = "https://tactical-stealth-squad.de"
[allowlist]
match = "glob"
include = ["TSS*"]
[instances.tss-combat]
label = "TSS Combat"
server = "TSS Combat Server"
headless = ["TSS-HC1", "TSS-HC2"]
"#;

fn id(s: &str) -> ServiceId {
    ServiceId::try_from(s).unwrap()
}

fn problems(agent: &str, discovered: Option<&str>) -> Vec<Problem> {
    match Config::parse(agent, discovered) {
        Err(ConfigError::Invalid(p)) => p,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn fixture_config_loads() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/config");
    let config = Config::load(&dir).unwrap();
    assert_eq!(config.site_host(), "tactical-stealth-squad.de");
    assert_eq!(config.instances().len(), 1);
    let instance = config.instances().values().next().unwrap();
    assert_eq!(instance.server(), &id("TSS Combat Server"));
    assert_eq!(instance.headless().len(), 2);
    assert_eq!(config.rate_limits().per_service_per_minute(), 6);
    assert_eq!(config.rate_limits().global_per_minute(), 20);
    let discovered = config.discovered().unwrap();
    assert_eq!(discovered.services().len(), 3);
    assert!(matches!(
        discovered.services()[&id("TSS Combat Server")],
        DiscoveredService::Server {
            game_port: 2330,
            query_port: 2331,
            ..
        }
    ));
}

#[test]
fn missing_discovered_is_fine() {
    let config = Config::parse(AGENT, None).unwrap();
    assert!(config.discovered().is_none());
}

#[test]
fn unknown_key_names_it() {
    let text = AGENT.replace(
        "include = [\"TSS*\"]",
        "include = [\"TSS*\"]\ninculde = [\"x\"]",
    );
    match Config::parse(&text, None) {
        Err(ConfigError::Toml { file, message }) => {
            assert_eq!(file, "agent.toml");
            assert!(message.contains("inculde"), "{message}");
        }
        other => panic!("expected Toml error, got {other:?}"),
    }
}

#[test]
fn unknown_key_in_discovered_is_rejected() {
    let discovered = r#"
generated_at = "x"
[services."TSS-HC1"]
role = "headless_client"
profiles_dir = 'C:\a'
rpt_glob = "*.rpt"
connects_to_port = 2330
password = "oops"
"#;
    assert!(matches!(
        Config::parse(AGENT, Some(discovered)),
        Err(ConfigError::Toml {
            file: "discovered.toml",
            ..
        })
    ));
}

#[test]
fn http_site_is_rejected() {
    let text = AGENT.replace("https://", "http://");
    assert_eq!(problems(&text, None), vec![Problem::SiteNotHttps]);
}

#[test]
fn zero_rate_limit_is_rejected() {
    let text = format!("{AGENT}\n[rate_limits]\nglobal_per_minute = 0\n");
    assert_eq!(
        problems(&text, None),
        vec![Problem::BadRateLimit {
            field: "global_per_minute"
        }]
    );
}

#[test]
fn instance_member_outside_allowlist() {
    let text = AGENT.replace("\"TSS-HC2\"]", "\"ASG-HC1\"]");
    assert_eq!(
        problems(&text, None),
        vec![Problem::NotPermitted {
            service: id("ASG-HC1"),
            used_in: "instance"
        }]
    );
}

#[test]
fn discovered_service_outside_allowlist() {
    let discovered = r#"
generated_at = "x"
[services."ASG-HC1"]
role = "headless_client"
profiles_dir = 'C:\a'
rpt_glob = "*.rpt"
connects_to_port = 2330
"#;
    assert_eq!(
        problems(AGENT, Some(discovered)),
        vec![Problem::NotPermitted {
            service: id("ASG-HC1"),
            used_in: "discovered"
        }]
    );
}

#[test]
fn service_in_two_instances() {
    let text = format!("{AGENT}\n[instances.other]\nlabel = \"Other\"\nserver = \"TSS-HC1\"\n");
    assert_eq!(
        problems(&text, None),
        vec![Problem::InTwoInstances {
            service: id("TSS-HC1")
        }]
    );
}

#[test]
fn server_slot_holds_a_headless_client() {
    let discovered = r#"
generated_at = "x"
[services."TSS Combat Server"]
role = "headless_client"
profiles_dir = 'C:\a'
rpt_glob = "*.rpt"
connects_to_port = 2330
"#;
    let p = problems(AGENT, Some(discovered));
    assert!(
        p.iter()
            .any(|p| matches!(p, Problem::ServerIsNotAServer { .. })),
        "{p:?}"
    );
}

#[test]
fn all_problems_are_reported() {
    let text = format!("{AGENT}\n[rate_limits]\nglobal_per_minute = 0\n")
        .replace("https://", "http://")
        .replace("\"TSS-HC2\"]", "\"ASG-HC1\"]");
    assert_eq!(problems(&text, None).len(), 3);
}

#[test]
fn relative_or_dotted_paths_are_rejected() {
    for path in [r"Servers\hc1", r"C:\a\..\b"] {
        let discovered = format!(
            "generated_at = \"x\"\n[services.\"TSS-HC1\"]\nrole = \"headless_client\"\nprofiles_dir = '{path}'\nrpt_glob = \"*.rpt\"\nconnects_to_port = 2330\n"
        );
        assert_eq!(
            problems(AGENT, Some(&discovered)),
            vec![Problem::BadPath {
                service: id("TSS-HC1"),
                path: path.to_owned()
            }]
        );
    }
}

#[test]
fn invalid_regex_is_a_problem() {
    let text = AGENT
        .replace("\"glob\"", "\"regex\"")
        .replace("[\"TSS*\"]", "[\"TSS(\"]");
    assert!(matches!(
        problems(&text, None).as_slice(),
        [Problem::Allowlist(_)]
    ));
}

#[test]
fn follow_interval_defaults_to_250_ms() {
    let config = Config::parse(AGENT, None).unwrap();
    assert_eq!(config.follow_interval(), Duration::from_millis(250));
    let set = format!("follow_interval_ms = 500\n{AGENT}");
    assert_eq!(
        Config::parse(&set, None).unwrap().follow_interval(),
        Duration::from_millis(500)
    );
}

#[test]
fn follow_interval_out_of_range_is_a_problem() {
    for ms in [40, 6000] {
        let text = format!("follow_interval_ms = {ms}\n{AGENT}");
        assert_eq!(problems(&text, None), vec![Problem::BadFollowInterval]);
    }
}

fn with_site(site: &str) -> String {
    AGENT.replace("https://tactical-stealth-squad.de", site)
}

#[test]
fn loopback_policy_accepts_http_localhost() {
    for site in [
        "http://localhost:8080",
        "http://127.0.0.1",
        "http://[::1]:3000",
        "https://localhost",
    ] {
        let config = Config::parse_with(&with_site(site), None, SitePolicy::LoopbackOnly);
        assert!(config.is_ok(), "{site}: {config:?}");
    }
}

#[test]
fn loopback_policy_refuses_remote_site() {
    match Config::parse_with(AGENT, None, SitePolicy::LoopbackOnly) {
        Err(ConfigError::Invalid(p)) => assert_eq!(p, vec![Problem::SiteNotLoopback]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn https_only_still_refuses_http_localhost() {
    assert_eq!(
        problems(&with_site("http://localhost:8080"), None),
        vec![Problem::SiteNotHttps]
    );
}

const FIXTURE_AGENT: &str = include_str!("../../../fixtures/config/agent.toml");
const FIXTURE_DISCOVERED: &str = include_str!("../../../fixtures/config/discovered.toml");

#[test]
fn agent_config_alone_loads_the_fixture() {
    let a = agent_core::config::AgentConfig::parse(FIXTURE_AGENT).unwrap();
    assert!(a.allowlist().permits("TSS-HC1"));
    assert!(!a.allowlist().permits("ASG-HC1"));
    assert!(
        a.instances()
            .contains_key(&agent_protocol::InstanceId::try_from("tss-combat").unwrap())
    );
    assert_eq!(a.text(), FIXTURE_AGENT);
}

#[test]
fn agent_config_reports_its_own_problems() {
    let text = FIXTURE_AGENT.replace("https://tactical-stealth-squad.de", "http://x");
    assert_eq!(
        agent_core::config::AgentConfig::parse(&text).unwrap_err(),
        ConfigError::Invalid(vec![Problem::SiteNotHttps])
    );
}

#[test]
fn baseline_ignores_the_allowlist() {
    let renamed = FIXTURE_DISCOVERED.replace("\"TSS-HC1\"", "\"ASG-HC9\"");
    let d = agent_core::config::Discovered::baseline(&renamed).unwrap();
    assert_eq!(d.services().len(), 3);
    assert!(d.services().contains_key(&id("ASG-HC9")));
    assert!(
        problems(FIXTURE_AGENT, Some(&renamed))
            .iter()
            .any(|p| matches!(p, Problem::NotPermitted { .. }))
    );
}

#[test]
fn baseline_rejects_broken_syntax() {
    assert!(matches!(
        agent_core::config::Discovered::baseline("x = "),
        Err(ConfigError::Toml { .. })
    ));
}

#[test]
fn fixture_round_trips() {
    let d = agent_core::config::Discovered::baseline(FIXTURE_DISCOVERED).unwrap();
    let text = d.to_toml();
    assert!(text.starts_with("# Written by `agent discover`; do not edit.\n"));
    let again = agent_core::config::Discovered::baseline(&text).unwrap();
    assert_eq!(again.services(), d.services());
    assert_eq!(again.generated_at(), d.generated_at());
    // The agent loads what discover writes.
    Config::parse(FIXTURE_AGENT, Some(&text)).unwrap();
}

#[test]
fn patterns_default_when_absent() {
    let config = Config::parse(AGENT, None).unwrap();
    let p = config.patterns();
    assert!((p.drain().similarity() - 0.4).abs() < f64::EPSILON);
    assert_eq!(p.drain().depth(), 4);
    assert_eq!(p.drain().max_children(), 100);
    assert_eq!(p.max_groups(), 10_000);
    assert_eq!(p.memory_bytes(), 256 * 1024 * 1024);
    let ends: Vec<&str> = p.startup_end().iter().map(regex::Regex::as_str).collect();
    assert_eq!(ends, ["^Initializing Steam server", "^sessionID: "]);
    assert!(p.noise().is_empty());
    let d = PatternsConfig::default();
    assert_eq!(d.max_groups(), p.max_groups());
    assert_eq!(d.memory_bytes(), p.memory_bytes());
}

#[test]
fn patterns_section_parses() {
    let text = format!(
        "{AGENT}\n[patterns]\nsimilarity = 0.5\ndepth = 5\nmax_children = 50\nmax_groups = 500\n\
         memory_mib = 64\nstartup_end = ['^Ready']\n\
         [[patterns.noise]]\nname = 'BattlEye chatter'\nregex = '^BattlEye Server: '\n"
    );
    let config = Config::parse(&text, None).unwrap();
    let p = config.patterns();
    assert!((p.drain().similarity() - 0.5).abs() < f64::EPSILON);
    assert_eq!(p.drain().depth(), 5);
    assert_eq!(p.drain().max_children(), 50);
    assert_eq!(p.max_groups(), 500);
    assert_eq!(p.memory_bytes(), 64 * 1024 * 1024);
    assert_eq!(p.startup_end().len(), 1);
    assert_eq!(p.startup_end()[0].as_str(), "^Ready");
    assert_eq!(p.noise().len(), 1);
    assert_eq!(p.noise()[0].name, "BattlEye chatter");
    assert!(p.noise()[0].regex.is_match("BattlEye Server: x"));
}

#[test]
fn bad_pattern_regex_names_the_key() {
    let text = format!("{AGENT}\n[[patterns.noise]]\nname = 'x'\nregex = '('\n");
    assert!(matches!(
        problems(&text, None).as_slice(),
        [Problem::BadPatternRegex { key, .. }] if key == "patterns.noise[0].regex"
    ));
    let text = format!("{AGENT}\n[patterns]\nstartup_end = ['ok', '(']\n");
    assert!(matches!(
        problems(&text, None).as_slice(),
        [Problem::BadPatternRegex { key, .. }] if key == "patterns.startup_end[1]"
    ));
}

#[test]
fn bad_pattern_value_is_a_problem() {
    let text = format!("{AGENT}\n[patterns]\nsimilarity = 0.0\ndepth = 2\n");
    assert_eq!(
        problems(&text, None),
        vec![
            Problem::BadPatternValue {
                field: "similarity"
            },
            Problem::BadPatternValue { field: "depth" },
        ]
    );
}

#[test]
fn unknown_patterns_key_is_rejected() {
    let text = format!("{AGENT}\n[patterns]\nfoo = 1\n");
    assert!(matches!(
        Config::parse(&text, None),
        Err(ConfigError::Toml { .. })
    ));
}

#[test]
fn logs_default_when_absent() {
    let config = Config::parse(AGENT, None).unwrap();
    assert_eq!(config.logs().memory_bytes(), 1024 * 1024 * 1024);
}

#[test]
fn logs_section_parses() {
    for mib in [64u64, 2048, 65_536] {
        let text = format!("{AGENT}\n[logs]\nmemory_mib = {mib}\n");
        let config = Config::parse(&text, None).unwrap();
        assert_eq!(
            config.logs().memory_bytes() as u64,
            mib * 1024 * 1024,
            "{mib}"
        );
    }
}

#[test]
fn bad_logs_value_is_a_problem() {
    for mib in [0u64, 63, 65_537] {
        let text = format!("{AGENT}\n[logs]\nmemory_mib = {mib}\n");
        assert_eq!(
            problems(&text, None),
            vec![Problem::BadLogsValue {
                field: "memory_mib"
            }],
            "{mib}"
        );
    }
    // Reported together with every other problem.
    let text = format!("follow_interval_ms = 1\n{AGENT}\n[logs]\nmemory_mib = 1\n");
    assert_eq!(
        problems(&text, None),
        vec![
            Problem::BadFollowInterval,
            Problem::BadLogsValue {
                field: "memory_mib"
            }
        ]
    );
    assert!(
        Problem::BadLogsValue {
            field: "memory_mib"
        }
        .to_string()
        .contains("logs.memory_mib")
    );
}

#[test]
fn unknown_logs_key_is_rejected() {
    let text = format!("{AGENT}\n[logs]\nfoo = 1\n");
    assert!(matches!(
        Config::parse(&text, None),
        Err(ConfigError::Toml { .. })
    ));
}

#[test]
fn log_level_parses_and_defaults_to_info() {
    assert_eq!(
        Config::parse(AGENT, None).unwrap().log_level(),
        LogLevel::Info
    );
    let text = format!("{AGENT}\n[log]\nlevel = \"debug\"\n");
    assert_eq!(
        Config::parse(&text, None).unwrap().log_level(),
        LogLevel::Debug
    );
}

#[test]
fn bad_log_level_is_a_problem_reported_with_the_others() {
    let text = format!("follow_interval_ms = 1\n{AGENT}\n[log]\nlevel = \"loud\"\n");
    let found = problems(&text, None);
    assert_eq!(
        found,
        vec![
            Problem::BadFollowInterval,
            Problem::BadLogLevel {
                value: "loud".to_owned()
            }
        ]
    );
    let message = found[1].to_string();
    assert!(message.contains("log.level"), "{message}");
    assert!(message.contains("error, warn, info, debug"), "{message}");
}

#[test]
fn unknown_log_key_is_rejected() {
    let text = format!("{AGENT}\n[log]\nfoo = 1\n");
    assert!(matches!(
        Config::parse(&text, None),
        Err(ConfigError::Toml { .. })
    ));
}
