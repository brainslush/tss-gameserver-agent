//! An in-memory [`ServiceSetup`] for tests: services by name, recording every call that
//! changes something, in order.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_host::{Installed, ProcessWait, ScmState, ServiceSetup, ServiceSpec};

/// A call the code under test made, in order. Queries are not recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Create(String, ServiceSpec),
    Update(String, ServiceSpec),
    Delete(String),
    Start(String),
    Stop(String, Duration),
}

#[derive(Debug, Default)]
pub struct FakeSetup {
    services: RefCell<BTreeMap<String, Installed>>,
    /// Each call, with the bytes of [`FakeSetup::observe`] at that moment.
    calls: RefCell<Vec<(Call, Option<Vec<u8>>)>>,
    /// A file whose contents are recorded with every call (to see what was copied when).
    pub observe: Option<PathBuf>,
    /// `stop` fails with this, and leaves the service as it was.
    pub stop_error: Option<io::ErrorKind>,
    /// What a successful `stop` reports about the process; `Waited` when unset.
    pub process_wait: Option<ProcessWait>,
    /// `create` and `update` fail with this Win32 code, and change nothing.
    pub config_error: Option<i32>,
}

impl FakeSetup {
    pub fn add(&self, name: &str, state: ScmState, binary: &Path) {
        self.services.borrow_mut().insert(
            name.to_owned(),
            Installed {
                state,
                binary: binary.to_owned(),
                exit_code: None,
            },
        );
    }

    pub fn state(&self, name: &str) -> Option<ScmState> {
        self.services.borrow().get(name).map(|s| s.state)
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.borrow().iter().map(|(c, _)| c.clone()).collect()
    }

    /// The bytes of the observed file at each call, in order.
    pub fn observed(&self) -> Vec<Option<Vec<u8>>> {
        self.calls.borrow().iter().map(|(_, b)| b.clone()).collect()
    }

    fn record(&self, call: Call) {
        let bytes = self.observe.as_ref().and_then(|p| std::fs::read(p).ok());
        self.calls.borrow_mut().push((call, bytes));
    }

    fn set_state(&self, name: &str, state: ScmState) -> io::Result<()> {
        let mut services = self.services.borrow_mut();
        let service = services
            .get_mut(name)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        service.state = state;
        Ok(())
    }
}

impl ServiceSetup for FakeSetup {
    fn query(&self, name: &str) -> io::Result<Option<Installed>> {
        Ok(self.services.borrow().get(name).cloned())
    }

    fn create(&self, name: &str, spec: &ServiceSpec) -> io::Result<()> {
        self.record(Call::Create(name.to_owned(), spec.clone()));
        if let Some(code) = self.config_error {
            return Err(io::Error::from_raw_os_error(code));
        }
        if self.services.borrow().contains_key(name) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        self.add(name, ScmState::Stopped, &spec.binary);
        Ok(())
    }

    fn update(&self, name: &str, spec: &ServiceSpec) -> io::Result<()> {
        self.record(Call::Update(name.to_owned(), spec.clone()));
        if let Some(code) = self.config_error {
            return Err(io::Error::from_raw_os_error(code));
        }
        let mut services = self.services.borrow_mut();
        let service = services
            .get_mut(name)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        service.binary.clone_from(&spec.binary);
        Ok(())
    }

    fn delete(&self, name: &str) -> io::Result<()> {
        self.record(Call::Delete(name.to_owned()));
        self.services
            .borrow_mut()
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn start(&self, name: &str) -> io::Result<()> {
        self.record(Call::Start(name.to_owned()));
        self.set_state(name, ScmState::Running)
    }

    fn stop(&self, name: &str, wait: Duration) -> io::Result<ProcessWait> {
        self.record(Call::Stop(name.to_owned(), wait));
        if let Some(kind) = self.stop_error {
            return Err(io::Error::from(kind));
        }
        self.set_state(name, ScmState::Stopped)?;
        Ok(self.process_wait.clone().unwrap_or(ProcessWait::Waited))
    }
}
