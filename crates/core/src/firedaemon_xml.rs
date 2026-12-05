//! The parts of a FireDaemon service export (`FireDaemon.exe --export`) the agent uses.

use std::fmt;

use agent_protocol::ServiceId;

use crate::config::WinPath;

/// A FireDaemon service: its name and the program it runs.
///
/// `parameters` can hold passwords (`-password=`), so `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct FireDaemonService {
    pub name: ServiceId,
    pub executable: WinPath,
    pub working_dir: WinPath,
    parameters: String,
}

impl FireDaemonService {
    #[must_use]
    pub fn new(
        name: ServiceId,
        executable: WinPath,
        working_dir: WinPath,
        parameters: String,
    ) -> Self {
        Self {
            name,
            executable,
            working_dir,
            parameters,
        }
    }

    /// The program's arguments, as one Windows command-line string.
    #[must_use]
    pub fn parameters(&self) -> &str {
        &self.parameters
    }
}

impl fmt::Debug for FireDaemonService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FireDaemonService")
            .field("name", &self.name)
            .field("executable", &self.executable)
            .field("working_dir", &self.working_dir)
            .field("parameters", &"<redacted>")
            .finish()
    }
}

/// Reads `/Service/Identification@name` and `/Service/Program@{executable, workingDir,
/// parameters}`.
///
/// # Errors
/// Names the missing or invalid element or attribute; never quotes a value.
pub fn parse(xml: &str) -> Result<FireDaemonService, String> {
    // roxmltree's messages can quote the text (an entity name, say), and `parameters` holds
    // passwords: report only where it went wrong.
    let doc = roxmltree::Document::parse(xml).map_err(|e| {
        let pos = e.pos();
        format!("not valid XML (line {}, column {})", pos.row, pos.col)
    })?;
    let service = doc.root_element();
    if service.tag_name().name() != "Service" {
        return Err("the root element is not `Service`".to_owned());
    }
    let child = |name: &str| {
        service
            .children()
            .find(|n| n.tag_name().name() == name)
            .ok_or_else(|| format!("no `{name}` element"))
    };
    let attr = |node: roxmltree::Node<'_, '_>, name: &str| {
        node.attribute(name)
            .map(str::to_owned)
            .ok_or_else(|| format!("`{}` has no `{name}`", node.tag_name().name()))
    };
    let ident = child("Identification")?;
    let program = child("Program")?;
    let name = ServiceId::try_from(attr(ident, "name")?)
        .map_err(|e| format!("`Identification@name` is not a service name: {e}"))?;
    let path = |a: &str| {
        WinPath::parse(&attr(program, a)?)
            .map_err(|_| format!("`Program@{a}` is not an absolute path"))
    };
    Ok(FireDaemonService {
        name,
        executable: path("executable")?,
        working_dir: path("workingDir")?,
        parameters: attr(program, "parameters").unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const COMBAT: &str = include_str!("../../../fixtures/firedaemon/export-TSS_Combat_Server.xml");
    const HC1: &str = include_str!("../../../fixtures/firedaemon/export-TSS-HC1.xml");
    const SAHARA: &str =
        include_str!("../../../fixtures/firedaemon/export-Clone-1-of-TSS_Combat_Server.xml");

    #[test]
    fn fixture_exports() {
        let names: Vec<String> = [COMBAT, HC1, SAHARA]
            .iter()
            .map(|x| parse(x).unwrap().name.as_str().to_owned())
            .collect();
        assert_eq!(
            names,
            [
                "TSS Combat Server",
                "TSS-HC1",
                "Clone-1-of-TSS Combat Server"
            ]
        );
        let hc1 = parse(HC1).unwrap();
        assert_eq!(
            hc1.executable.as_str(),
            r"C:\Games\Arma3\A3MasterTSS\arma3server_x64.exe"
        );
        assert_eq!(hc1.working_dir.as_str(), r"C:\Games\Arma3\A3MasterTSS");
        assert!(hc1.parameters().starts_with("-client -name=hc1"));
    }

    #[test]
    fn debug_hides_parameters() {
        let shown = format!("{:?}", parse(HC1).unwrap());
        assert!(!shown.contains("REDACTED"));
        assert!(!shown.contains("-password"));
    }

    #[test]
    fn xml_errors_do_not_quote_parameters() {
        let xml = r#"<Service><Program parameters="-password=s&hidden;x" /></Service>"#;
        let err = parse(xml).unwrap_err();
        assert!(!err.contains("hidden"), "{err}");
    }

    #[test]
    fn missing_program_is_an_error() {
        let xml = r#"<Service><Identification name="X" /></Service>"#;
        assert!(parse(xml).unwrap_err().contains("Program"));
    }

    proptest! {
        #[test]
        fn never_panics(xml in ".{0,200}") {
            let _ = parse(&xml);
        }
    }
}
