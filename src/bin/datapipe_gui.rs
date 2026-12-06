//! Graphical user interface executable for datapipe.

use datapipe::logger::init_logger;
use std::process::ExitCode;

fn main() -> ExitCode {
    // Install aws-lc-rs as the rustls crypto provider, preferring hybrid
    // post-quantum key exchange (X25519MLKEM768)
    datapipe::crypto_provider::install_default_crypto_provider();

    // Initialize logger for background pipeline logging
    let _log_handle = match init_logger("/var/tmp", "datapipe-gui", false) {
        Ok(handle) => Some(handle),
        Err(err) => {
            eprintln!("Warning: Failed to initialize logger: {err}");
            None
        }
    };

    match datapipe::gui::run_gui() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error running datapipe GUI: {err}");
            ExitCode::FAILURE
        }
    }
}
