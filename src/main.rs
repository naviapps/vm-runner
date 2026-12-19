#[cfg(unix)]
fn main() -> std::process::ExitCode {
    vm_runner_receipt::receipt_main()
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("vm-runner-receipt requires a Unix host");
    std::process::ExitCode::FAILURE
}
