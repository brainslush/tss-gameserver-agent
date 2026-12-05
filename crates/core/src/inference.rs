//! Log-path and role inference (handoff §8.2): from a FireDaemon service, its `-par=` file and
//! its `server.cfg`, work out what the agent needs to know about the service.
//!
//! Files are read only through the reader passed in, so this stays pure. Nothing taken from
//! the arguments except paths, ports and the headless client's name ends up in the result or
//! in an error: `-password=` never does.

use std::fmt;

use agent_protocol::ServiceId;

use crate::cmdline::split;
use crate::config::WinPath;
use crate::firedaemon_xml::FireDaemonService;
use crate::parfile;
use crate::server_cfg::{self, TimeStampFormat};

/// Arma's game port when `-port=` is missing.
pub const DEFAULT_GAME_PORT: u16 = 2302;

/// Reads a file on the host: its text, or a message saying why it couldn't.
pub type Reader<'a> = dyn Fn(&WinPath) -> Result<String, String> + 'a;

/// What a service is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    Server {
        game_port: u16,
        /// The Steam query port: the game port plus one.
        query_port: u16,
        /// The console log's file name in the profiles dir, with `<pid>` for the game PID.
        console_log: Option<String>,
        server_cfg: Option<WinPath>,
        time_stamp_format: TimeStampFormat,
    },
    HeadlessClient {
        name: Option<String>,
        connect_host: String,
        connect_port: u16,
    },
}

/// What the inference found for one service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inferred {
    pub service: ServiceId,
    pub role: Role,
    pub par_file: Option<WinPath>,
    pub profiles_dir: WinPath,
    /// The RPT file-name glob inside `profiles_dir`, e.g. `arma3server_x64_*.rpt`.
    pub rpt_glob: String,
}

/// Why a service's configuration couldn't be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InferError {
    /// No `-profiles=`, so the logs can't be placed.
    NoProfiles,
    BadPath {
        arg: &'static str,
        path: String,
    },
    Read {
        path: String,
        message: String,
    },
    BadPort {
        arg: &'static str,
    },
    BadConnect,
}

impl fmt::Display for InferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProfiles => f.write_str(
                "no -profiles= argument: the agent can't tell where the logs are; add -profiles=",
            ),
            Self::BadPath { arg, path } => write!(f, "-{arg}= is not a usable path: {path}"),
            Self::Read { path, message } => write!(f, "can't read {path}: {message}"),
            Self::BadPort { arg } => write!(f, "-{arg}= is not a port number"),
            Self::BadConnect => f.write_str("-connect= is missing or not <host>:<port>"),
        }
    }
}

impl std::error::Error for InferError {}

/// The arguments of the command line and then the par file; look-ups take the first match.
struct Args(Vec<String>);

impl Args {
    /// The value of `-name=…`, matched ignoring ASCII case.
    fn value(&self, name: &str) -> Option<&str> {
        self.0.iter().find_map(|a| {
            let (key, value) = a.split_once('=')?;
            let key = key.strip_prefix('-')?;
            key.eq_ignore_ascii_case(name).then_some(value)
        })
    }

    fn flag(&self, name: &str) -> bool {
        self.0.iter().any(|a| {
            a.strip_prefix('-')
                .is_some_and(|f| f.eq_ignore_ascii_case(name))
        })
    }
}

fn resolve(base: &WinPath, arg: &'static str, value: &str) -> Result<WinPath, InferError> {
    base.resolve(value).map_err(|path| InferError::BadPath {
        arg,
        // A quote in a path means quoting went wrong (usually a `\` right before the closing
        // `"`), and the value then runs on into the following arguments, passwords included.
        path: if path.contains('"') {
            QUOTE_ACCIDENT.to_owned()
        } else {
            path
        },
    })
}

const QUOTE_ACCIDENT: &str =
    "(not shown: it contains a quote; check for a \\ right before a closing \")";

fn read(read: &Reader<'_>, path: &WinPath) -> Result<String, InferError> {
    read(path).map_err(|message| InferError::Read {
        path: path.to_string(),
        message,
    })
}

/// Infers one service's role, log locations and ports (handoff §8.2).
///
/// # Errors
/// When `-profiles=` is missing, a path or port is unusable, or a file can't be read.
pub fn infer(service: &FireDaemonService, reader: &Reader<'_>) -> Result<Inferred, InferError> {
    let base = &service.working_dir;
    let mut args = split(service.parameters());
    let par_file = match Args(args.clone()).value("par") {
        Some(p) => Some(resolve(base, "par", p)?),
        None => None,
    };
    if let Some(par) = &par_file {
        args.extend(parfile::parse(&read(reader, par)?));
    }
    let args = Args(args);
    let profiles_dir = resolve(
        base,
        "profiles",
        args.value("profiles")
            .filter(|v| !v.is_empty())
            .ok_or(InferError::NoProfiles)?,
    )?;
    let exe = service.executable.as_str();
    let exe = exe.rsplit('\\').next().unwrap_or(exe);
    let stem = match exe.len().checked_sub(4) {
        Some(i) if exe.is_char_boundary(i) && exe[i..].eq_ignore_ascii_case(".exe") => &exe[..i],
        _ => exe,
    };
    let role = if args.flag("client") {
        let connect = args.value("connect").ok_or(InferError::BadConnect)?;
        // `-connect=<host>:<port>`, or `-connect=<host>` with the port in `-port=`.
        let (host, connect_port) = match connect.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().map_err(|_| InferError::BadConnect)?),
            None => (
                connect,
                match args.value("port") {
                    Some(p) => p.parse().map_err(|_| InferError::BadPort { arg: "port" })?,
                    None => DEFAULT_GAME_PORT,
                },
            ),
        };
        if host.is_empty() {
            return Err(InferError::BadConnect);
        }
        Role::HeadlessClient {
            name: args.value("name").map(str::to_owned),
            connect_host: host.to_owned(),
            connect_port,
        }
    } else {
        let game_port: u16 = match args.value("port") {
            Some(p) => p.parse().map_err(|_| InferError::BadPort { arg: "port" })?,
            None => DEFAULT_GAME_PORT,
        };
        let query_port = game_port
            .checked_add(1)
            .ok_or(InferError::BadPort { arg: "port" })?;
        let server_cfg = match args.value("config") {
            Some(c) => Some(resolve(base, "config", c)?),
            None => None,
        };
        let cfg = match &server_cfg {
            Some(path) => server_cfg::parse(&read(reader, path)?),
            None => server_cfg::ServerCfg::default(),
        };
        Role::Server {
            game_port,
            query_port,
            console_log: cfg.logfile.as_deref().map(console_log_pattern),
            server_cfg,
            time_stamp_format: cfg.time_stamp_format,
        }
    };
    Ok(Inferred {
        service: service.name.clone(),
        role,
        par_file,
        profiles_dir,
        rpt_glob: format!("{stem}_*.rpt"),
    })
}

/// `Combat_server.log` → `Combat_server_<pid>.log`: Arma inserts the game PID before the
/// extension.
fn console_log_pattern(logfile: &str) -> String {
    match logfile.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.contains('\\') => {
            format!("{stem}_<pid>.{ext}")
        }
        _ => format!("{logfile}_<pid>"),
    }
}
