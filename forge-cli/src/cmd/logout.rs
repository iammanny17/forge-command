use super::workflow::report_dir;
use serde::Serialize;
use std::fs;
use std::io;

#[derive(Serialize)]
struct LogoutStatus {
    signed_out: bool,
    was_connected: bool,
    message: &'static str,
}

/// Disconnects the current workspace from any connected Forge account while preserving local reports.
pub fn run(json: bool) -> Result<(), String> {
    let dir = report_dir();
    let owner = dir.join("account.json");
    let removed_account = match fs::remove_file(&owner) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(format!("could not disconnect workspace: {error}")),
    };
    let tickets = dir.join("cli-login");
    let removed_tickets = match fs::remove_dir_all(&tickets) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(format!("could not clear CLI login state: {error}")),
    };

    let was_connected = removed_account || removed_tickets;
    let message = if was_connected {
        "Signed out. This workspace is disconnected from your Forge account."
    } else {
        "Not signed in. This workspace is not connected to a Forge account."
    };

    if json {
        let payload = LogoutStatus {
            signed_out: true,
            was_connected,
            message,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!("{message}");
    }
    Ok(())
}
