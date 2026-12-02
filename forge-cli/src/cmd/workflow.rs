use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::{Host, Url};

const PREVIEW_ORIGIN: &str = "http://127.0.0.1:38765";

pub(super) fn report_dir() -> PathBuf {
    PathBuf::from(".forge")
}

fn unique_suffix() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    )
}

fn save_report(name: &str, report: &impl Serialize) -> Result<(), String> {
    write_report(&report_dir().join(name), report)
}

pub(super) fn write_report(path: &Path, report: &impl Serialize) -> Result<(), String> {
    let dir = path.parent().ok_or("report path has no parent")?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("invalid report name")?;
    fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let scratch = dir.join(format!(".{name}-{}", unique_suffix()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&scratch).map_err(|error| error.to_string())?;
    let result = (|| {
        serde_json::to_writer(&mut file, report).map_err(|error| error.to_string())?;
        file.flush().map_err(|error| error.to_string())?;
        drop(file);
        fs::rename(&scratch, path).map_err(|error| format!("{}: {error}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&scratch);
    }
    result
}

#[derive(Serialize)]
struct HttpCheck<'a> {
    target: &'a str,
    status: u16,
    elapsed_ms: u128,
}

fn check_target(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|_| "provide an HTTP URL on IPv4 or IPv6 loopback")?;
    let loopback = match url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    };
    if url.scheme() != "http"
        || !loopback
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "provide a plain HTTP loopback URL without credentials, query, or fragment".into(),
        );
    }
    Ok(url)
}

pub fn ptest(raw: &str, json: bool) -> Result<(), String> {
    let target = check_target(raw)?;
    let client = local_client(Duration::from_secs(3))?;
    let started = Instant::now();
    let response = client
        .head(target.clone())
        .send()
        .map_err(|error| error.to_string())?;
    let report = HttpCheck {
        target: target.as_str(),
        status: response.status().as_u16(),
        elapsed_ms: started.elapsed().as_millis(),
    };
    save_report("http-check.json", &report)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
        );
    } else {
        println!(
            "HEAD {} returned HTTP {} in {} ms",
            report.target, report.status, report.elapsed_ms
        );
    }
    Ok(())
}

fn local_client(timeout: Duration) -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|error| error.to_string())
}

#[derive(Serialize, Deserialize)]
struct LoginTicket {
    expires_at_ms: u128,
    #[serde(default)]
    approved: bool,
}

fn cli_sign_in(
    reports: &Path,
    no_open: bool,
    mut server: Option<&mut Child>,
) -> Result<(), String> {
    let id = super::scan::new_id()?;
    let ticket = reports.join("cli-login").join(format!("{id}.json"));
    let lifetime = Duration::from_secs(600);
    let expires_at_ms = (SystemTime::now() + lifetime)
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_millis();
    write_report(
        &ticket,
        &LoginTicket {
            expires_at_ms,
            approved: false,
        },
    )?;
    let url = format!("{PREVIEW_ORIGIN}/cli-login/start?ticket={id}");
    println!("Connect the CLI in your browser: {url}");
    if !no_open {
        open_browser(&url);
    }
    let deadline = Instant::now() + lifetime;
    let result = (|| {
        while Instant::now() < deadline {
            let receipt = fs::read(&ticket).map_err(|error| error.to_string())?;
            let receipt: LoginTicket =
                serde_json::from_slice(&receipt).map_err(|error| error.to_string())?;
            if receipt.approved {
                println!("Signed in. This workspace is connected to your Forge account.");
                return Ok(());
            }
            if let Some(child) = server.as_deref_mut() {
                if child
                    .try_wait()
                    .map_err(|error| error.to_string())?
                    .is_some()
                {
                    return Err("the preview server exited during sign-in".into());
                }
            }
            thread::sleep(Duration::from_millis(300));
        }
        Err("CLI sign-in expired. Run forge login again.".into())
    })();
    let _ = fs::remove_file(ticket);
    result
}

pub fn preview(login: bool, no_open: bool) -> Result<(), String> {
    let app = std::env::var_os("FORGE_PREVIEW_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../forge-webapp"));
    if !app.join("node_modules/next/package.json").is_file() {
        return Err(format!(
            "Install preview dependencies with npm ci in {}",
            app.display()
        ));
    }
    let reports = std::env::current_dir()
        .map_err(|error| error.to_string())?
        .join(report_dir());
    let mut hasher = DefaultHasher::new();
    reports.hash(&mut hasher);
    let project = format!("{:016x}", hasher.finish());
    let launch_id = unique_suffix();
    let client = local_client(Duration::from_secs(3))?;
    let url = format!("{PREVIEW_ORIGIN}/");
    if let Some(marker) = preview_marker(&client) {
        if marker.project != project {
            return Err("the preview port is already in use by a different Forge project".into());
        }
        if login {
            return cli_sign_in(&reports, no_open, None);
        }
        println!("Forge preview: {url}");
        if !no_open {
            open_browser(&url);
        }
        return Ok(());
    }

    let mut child = Command::new("npm")
        .args([
            "run",
            "dev",
            "--",
            "--hostname",
            "127.0.0.1",
            "--port",
            "38765",
        ])
        .current_dir(&app)
        .env("FORGE_CLI_PREVIEW", "1")
        .env("FORGE_REPORT_DIR", &reports)
        .env("FORGE_WEB_ORIGIN", PREVIEW_ORIGIN)
        .env("FORGE_PREVIEW_PROJECT", &project)
        .env("FORGE_PREVIEW_LAUNCH", &launch_id)
        .env("NEXT_TELEMETRY_DISABLED", "1")
        .spawn()
        .map_err(|error| format!("could not start Next.js: {error}"))?;
    println!("Forge preview: {url}");
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut ready = false;
    while (login || !no_open) && Instant::now() < deadline {
        if child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("the preview server exited before it was ready".into());
        }
        if preview_marker(&client)
            .is_some_and(|marker| marker.project == project && marker.launch == launch_id)
        {
            ready = true;
            if !login {
                open_browser(&url);
            }
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }
    if login {
        if !ready {
            eprintln!("Forge preview did not become ready. Retry forge login after it starts.");
        } else if let Err(error) = cli_sign_in(&reports, no_open, Some(&mut child)) {
            eprintln!("forge: {error}");
        } else {
            println!("The preview is running. Press Ctrl-C to stop it.");
        }
    }
    let status = child.wait().map_err(|error| error.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("preview server exited with {status}"))
    }
}

#[derive(Deserialize)]
struct PreviewMarker {
    project: String,
    launch: String,
}

fn preview_marker(client: &Client) -> Option<PreviewMarker> {
    client
        .get(format!("{PREVIEW_ORIGIN}/ready"))
        .send()
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .ok()
        .and_then(|body| serde_json::from_str(&body).ok())
}

fn open_browser(url: &str) {
    let mut command = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(target_os = "windows") {
        let mut command = Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        Command::new("xdg-open")
    };
    if !command
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        eprintln!("Open {url} in your browser.");
    }
}

#[cfg(test)]
mod tests {
    use super::check_target;

    #[test]
    fn http_check_accepts_only_literal_loopback_targets() {
        for target in ["http://127.0.0.1:3000/health", "http://[::1]:3000/health"] {
            assert!(check_target(target).is_ok(), "{target}");
        }
        for target in [
            "https://127.0.0.1/",
            "http://localhost/",
            "http://192.0.2.1/",
            "http://user@127.0.0.1/",
            "http://127.0.0.1/?query",
            "http://127.0.0.1/#fragment",
        ] {
            assert!(check_target(target).is_err(), "{target}");
        }
    }
}
