//! Public native entry point for configuration, local verification, and Actions.

use crate::{
    Check, candidate_config, cli_policy, controller_runtime, local_plan, local_workspace,
    run_receipt,
};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = r#"Run local native verification and trusted Actions in disposable VMs.

Usage: vm-runner [--config PATH] COMMAND [OPTIONS]

Commands:
  config-example        Print the bundled example configuration
  candidate-config      Generate configuration for a prepared Tart base
  preflight             Verify the configured host and repository identities
    --config-only       Validate configuration without host tools or GitHub access
  launch-agent          Print the host's launchd service configuration
  snapshot-workspace    Inspect a local Git worktree snapshot
  prepare-local-sources Prepare an offline ZIP from pinned Git sources
  recover               Recover unfinished VM jobs
  probe PROFILE         Probe an explicitly provisioned VM profile
  serve [--once]        Run the Actions controller
  hold-idle             Hold the execution lease during an idle controller switch
  queue-status          Diagnose a known queued Actions run without acting on it
  verify-workspace      Verify a local source snapshot in a provisioned VM
  run-local-plan        Execute a validated JSON plan in a provisioned VM

Use --help with a command for more details."#;

fn configuration_path(path: Option<&Path>, command: &str) -> Check<PathBuf> {
    Ok(path
        .ok_or_else(|| format!("--config is required for {command}"))?
        .to_path_buf())
}

fn installation_executable() -> Check<PathBuf> {
    Ok(std::env::current_exe()?.canonicalize()?)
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
    if matches!(
        arguments.first().and_then(|argument| argument.to_str()),
        Some("--tart-extractor-protocol" | "--install-tart-sources-v1")
    ) {
        run_receipt(arguments.into_iter())?;
        return Ok(ExitCode::SUCCESS);
    }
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
                    .write_all(include_bytes!("../config.example.toml"))?;
            } else {
                return invalid_arguments(command);
            }
        }
        "candidate-config" => {
            if help {
                println!(
                    "Usage: vm-runner --config PATH candidate-config PROFILE RECEIPT_JSON\n       vm-runner --config PATH candidate-config PROFILE --local-base NAME FINGERPRINT_JSON MANIFEST_SHA256 --output PATH"
                );
            } else {
                match remaining {
                    [profile, receipt] => candidate_config::write(
                        &configuration_path(config.as_deref(), command)?,
                        profile.to_str().ok_or("Profile must be UTF-8")?,
                        Path::new(receipt),
                        io::stdout().lock(),
                    )?,
                    [
                        profile,
                        local,
                        name,
                        fingerprint,
                        digest,
                        output,
                        destination,
                    ] if local == "--local-base" && output == "--output" => {
                        candidate_config::write_local(
                            &configuration_path(config.as_deref(), command)?,
                            profile.to_str().ok_or("Profile must be UTF-8")?,
                            name.to_str().ok_or("VM name must be UTF-8")?,
                            Path::new(fingerprint),
                            digest.to_str().ok_or("Manifest SHA-256 must be UTF-8")?,
                            Path::new(destination),
                        )?;
                    }
                    _ => return invalid_arguments(command),
                }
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
        "run-local-plan" => {
            if help {
                println!(
                    "Usage: vm-runner --config PATH run-local-plan PROFILE --results DIRECTORY [--candidate-config OUTPUT] < PLAN_JSON"
                );
            } else {
                let (profile, results, candidate) = match remaining {
                    [profile, flag, results] if flag == "--results" => (profile, results, None),
                    [profile, flag, results, option, destination]
                        if flag == "--results" && option == "--candidate-config" =>
                    {
                        (profile, results, Some(Path::new(destination)))
                    }
                    _ => return invalid_arguments(command),
                };
                return local_plan::run(
                    &configuration_path(config.as_deref(), command)?,
                    profile.to_str().ok_or("Profile must be UTF-8")?,
                    Path::new(results),
                    candidate,
                    io::stdin().lock(),
                    io::stdout().lock(),
                );
            }
        }
        "verify-workspace" if help => println!("{}", local_workspace::USAGE),
        "verify-workspace" => {
            return local_workspace::run(
                &configuration_path(config.as_deref(), command)?,
                remaining,
                io::stdout().lock(),
            );
        }
        "preflight" if remaining.is_empty() => {
            controller_runtime::preflight(&configuration_path(config.as_deref(), command)?)?;
        }
        "recover" if help => println!("Usage: vm-runner --config PATH recover"),
        "recover" if remaining.is_empty() => {
            controller_runtime::recover(&configuration_path(config.as_deref(), command)?)?;
        }
        "probe" if help => println!("Usage: vm-runner --config PATH probe PROFILE"),
        "probe" if remaining.len() == 1 => {
            controller_runtime::probe(
                &configuration_path(config.as_deref(), command)?,
                remaining[0].to_str().ok_or("Profile must be UTF-8")?,
            )?;
        }
        "serve" if help => println!("Usage: vm-runner --config PATH serve [--once]"),
        "serve" if remaining.is_empty() || remaining == ["--once"] => {
            return controller_runtime::serve(
                &configuration_path(config.as_deref(), command)?,
                !remaining.is_empty(),
            );
        }
        "hold-idle" if help => println!("Usage: vm-runner --config PATH hold-idle"),
        "hold-idle" if remaining.is_empty() => {
            controller_runtime::hold_idle(&configuration_path(config.as_deref(), command)?)?;
        }
        "queue-status" if help => {
            println!("Usage: vm-runner --config PATH queue-status OWNER/REPO RUN_ID")
        }
        "queue-status" if remaining.len() == 2 => {
            controller_runtime::queue_status(
                &configuration_path(config.as_deref(), command)?,
                remaining[0].to_str().ok_or("Repository must be UTF-8")?,
                remaining[1]
                    .to_str()
                    .ok_or("RUN_ID must be a positive integer")?
                    .parse()?,
                io::stdout().lock(),
            )?;
        }
        "preflight" | "recover" | "probe" | "serve" | "hold-idle" | "queue-status" => {
            return invalid_arguments(command);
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
