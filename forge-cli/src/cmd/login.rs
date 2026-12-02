use super::workflow::{open_browser, report_dir, write_report};
use super::HOSTED_ORIGIN;
use reqwest::blocking::Client;
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};
use url::Url;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Account {
    user_id: String,
    provider: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn save_account(account: &Account, state: &str) -> Result<(), String> {
    let dir = report_dir();
    let owner = dir.join("account.json");
    let pending = dir.join(format!(".account-{state}"));
    write_report(&pending, account)?;
    let link = fs::hard_link(&pending, &owner);
    let _ = fs::remove_file(pending);
    if let Err(error) = link {
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(format!("could not connect workspace: {error}"));
        }
        let current: Account = serde_json::from_slice(&fs::read(owner).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        if current != *account {
            return Err("this workspace is already connected to another Forge account".into());
        }
    }
    Ok(())
}

fn callback_code(stream: &TcpStream, state: &str) -> Option<String> {
    // Accepted sockets inherit O_NONBLOCK from the non-blocking listener on macOS/BSD.
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let mut reader = BufReader::new(stream.take(4096));
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_ascii_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    let target = parts.next()?;
    if !target.starts_with("/callback?") {
        return None;
    }
    let url = Url::parse(&format!("{HOSTED_ORIGIN}{target}")).ok()?;
    if url.query_pairs().find(|(key, _)| key == "state")?.1 != state {
        return None;
    }
    let code = url.query_pairs().find(|(key, _)| key == "code")?.1;
    (!code.is_empty() && code.len() <= 2048).then(|| code.into_owned())
}

fn respond(stream: &mut TcpStream, status: &str, location: Option<&str>, message: &str) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let location_header = location
        .map(|loc| format!("Location: {loc}\r\n"))
        .unwrap_or_default();
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\n{location_header}Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{message}",
        message.len()
    );
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

pub fn run(no_open: bool) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let state = super::scan::new_id()?;
    let verifier = format!("{}{}", super::scan::new_id()?, super::scan::new_id()?);
    let challenge = hex(digest(&SHA256, verifier.as_bytes()).as_ref());
    let url =
        format!("{HOSTED_ORIGIN}/cli-auth/start?port={port}&state={state}&challenge={challenge}");
    println!("Sign in to Forge in your browser: {url}");
    if !no_open {
        open_browser(&url);
    }

    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(600);
    while Instant::now() < deadline {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(error) => return Err(error.to_string()),
        };
        let Some(code) = callback_code(&stream, &state) else {
            respond(
                &mut stream,
                "400 Bad Request",
                None,
                "Invalid Forge sign-in callback.",
            );
            continue;
        };
        let result = (|| {
            let response = client
                .post(format!("{HOSTED_ORIGIN}/cli-auth/exchange"))
                .header("Content-Type", "application/json")
                .body(serde_json::json!({ "code": code, "verifier": verifier }).to_string())
                .send()
                .and_then(|response| response.error_for_status())
                .and_then(|response| response.text())
                .map_err(|e| format!("could not verify hosted sign-in: {e}"))?;
            let account: Account = serde_json::from_str(&response).map_err(|e| e.to_string())?;
            save_account(&account, &state)
        })();
        if let Err(error) = result {
            respond(
                &mut stream,
                "400 Bad Request",
                None,
                "Forge could not finish sign-in. Check your terminal.",
            );
            return Err(error);
        }
        let dashboard = format!("{HOSTED_ORIGIN}/");
        respond(
            &mut stream,
            "303 See Other",
            Some(&dashboard),
            "Signed in to Forge. Redirecting to the Forge dashboard...",
        );
        println!("Signed in. This workspace is connected to your Forge account.");
        return Ok(());
    }
    Err("Forge sign-in expired. Run forge login again.".into())
}

#[cfg(test)]
mod tests {
    use super::callback_code;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn callback_code_waits_for_delayed_write_from_nonblocking_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).unwrap();
            thread::sleep(Duration::from_millis(50));
            write!(
                sock,
                "GET /callback?code=abc.xyz&state=state123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            .unwrap();
        });

        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };

        assert_eq!(
            callback_code(&stream, "state123").as_deref(),
            Some("abc.xyz")
        );
        client.join().unwrap();
    }
}
