//! The `tss-gameserver-agent` binary: the Windows service and its subcommands
//! (`install`, `uninstall`, `discover`, `run`), wired together in later issues.

fn main() -> std::process::ExitCode {
    agent::cli::main()
}
