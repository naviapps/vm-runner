#[cfg(unix)]
fn main() -> std::process::ExitCode {
    vm_runner_receipt::runner_main()
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("vm-runner requires a Unix host");
    std::process::ExitCode::FAILURE
}
