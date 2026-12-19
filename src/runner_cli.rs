//! Public native entry point. VM effects still use the installed runtime bridge.

use crate::{Check, cli_policy, run_receipt};
use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const USAGE: &str = r#"Run local native verification and trusted Actions in disposable VMs.

Usage: vm-runner [--config PATH] COMMAND [OPTIONS]

Commands:
  config-example        Print the bundled example configuration
  preflight             Verify the configured host and repository identities
    --config-only       Validate configuration without host tools or GitHub access
  launch-agent          Print the host's launchd service configuration
  snapshot-workspace    Inspect a local Git worktree snapshot
  prepare-local-sources Prepare an offline ZIP from pinned Git sources
  recover               Recover unfinished VM jobs
  probe PROFILE         Probe an explicitly provisioned VM profile
  serve [--once]        Run the Actions controller
  verify-workspace      Verify a local source snapshot in a provisioned VM

Use --help with a command for more details."#;

fn configuration_path(path: Option<&Path>, command: &str) -> Check<PathBuf> {
    Ok(path
        .ok_or_else(|| format!("--config is required for {command}"))?
        .to_path_buf())
}

fn installation_executable() -> Check<PathBuf> {
    Ok(std::env::current_exe()?.canonicalize()?)
}

fn bridge(executable: &Path, arguments: &[OsString]) -> Check<ExitCode> {
    let interpreter = executable
        .parent()
        .ok_or("Invalid VM Runner installation directory")?
        .join("python");
    // Replace this process so termination signals, the execution lease and the
    // final exit status belong to the runtime that performs the VM operation.
    // An installed interpreter resolves its own wheel without ambient imports.
    let error = Command::new(&interpreter)
        .args(["-I", "-B", "-m", "vm_runner"])
        .args(arguments)
        .exec();
    eprintln!(
        "vm-runner: could not start installed Python runtime at {}: {error}",
        interpreter.display()
    );
    Ok(ExitCode::FAILURE)
}

fn native_preflight(config: &Path) -> Check<()> {
    let loaded =
        cli_policy::load_file(config, "preflight").map_err(|error| format!("--config: {error}"))?;
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &loaded["plan"]["summary"])?;
    writeln!(output)?;
    Ok(())
}

fn invalid_arguments(command: &str) -> Check<ExitCode> {
    Err(format!("Unexpected arguments for {command}").into())
}

fn run(arguments: Vec<OsString>) -> Check<ExitCode> {
    let mut index = 0;
    let mut config = None;
    while let Some(argument) = arguments.get(index) {
        if argument == "-h" || argument == "--help" {
            println!("{USAGE}");
            return Ok(ExitCode::SUCCESS);
        }
        if argument == "--config" {
            config = Some(PathBuf::from(
                arguments.get(index + 1).ok_or("--config requires a path")?,
            ));
            index += 2;
        } else if let Some(path) = argument
            .to_str()
            .and_then(|text| text.strip_prefix("--config="))
        {
            config = Some(PathBuf::from(path));
            index += 1;
        } else {
            break;
        }
    }
    let command = arguments
        .get(index)
        .and_then(|argument| argument.to_str())
        .ok_or("A command is required; use --help")?;
    let remaining = &arguments[index + 1..];
    let help = remaining.len() == 1 && matches!(remaining[0].to_str(), Some("-h" | "--help"));
    match command {
        "config-example" => {
            if help {
                println!("Usage: vm-runner config-example");
            } else if remaining.is_empty() {
                io::stdout()
                    .lock()
                    .write_all(include_bytes!("../vm_runner/config.example.toml"))?;
            } else {
                return invalid_arguments(command);
            }
        }
        "preflight" if help => println!("Usage: vm-runner --config PATH preflight [--config-only]"),
        "preflight" if remaining.iter().any(|argument| argument == "--config-only") => {
            if remaining.iter().any(|argument| argument != "--config-only") {
                return invalid_arguments(command);
            }
            native_preflight(&configuration_path(config.as_deref(), command)?)?;
        }
        "launch-agent" => {
            if help {
                println!("Usage: vm-runner --config PATH launch-agent");
            } else if remaining.is_empty() {
                let path = configuration_path(config.as_deref(), command)?;
                let loaded = cli_policy::load_file(&path, command)
                    .map_err(|error| format!("--config: {error}"))?;
                cli_policy::launch_native_agent(
                    &path,
                    &installation_executable()?,
                    &loaded,
                    io::stdout().lock(),
                )?;
            } else {
                return invalid_arguments(command);
            }
        }
        "snapshot-workspace" | "prepare-local-sources" => {
            run_receipt(arguments[index..].iter().cloned())?;
        }
        "preflight" | "recover" | "probe" | "serve" | "verify-workspace" => {
            return bridge(&installation_executable()?, &arguments);
        }
        _ => return Err(format!("Unknown command {command:?}; use --help").into()),
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).collect()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("vm-runner: {error}");
            ExitCode::from(2)
        }
    }
}
