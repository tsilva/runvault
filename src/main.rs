use runvault::cli;

#[tokio::main(worker_threads = 2)]
async fn main() {
    // Avoid rendering request, credential or provider diagnostics on failure.
    std::panic::set_hook(Box::new(|_| eprintln!("internal error")));
    let code = match cli::entry().await {
        Ok(code) => code,
        Err(e) if e.to_string() == "not implemented" => {
            eprintln!("not implemented");
            1
        }
        Err(_) => {
            eprintln!("Runvault request failed; private diagnostics withheld");
            1
        }
    };
    std::process::exit(code)
}
