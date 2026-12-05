use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Send a synchronous HTTP/1.1 JSON request over Firecracker's Unix API socket.
pub fn call(sock_path: &Path, method: &str, path: &str, body: Option<&Value>) -> Result<String> {
    let mut stream = UnixStream::connect(sock_path)
        .with_context(|| format!("connect Firecracker socket {}", sock_path.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    let payload = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };

    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes())?;
    if !payload.is_empty() {
        stream.write_all(&payload)?;
    }

    let mut resp = Vec::with_capacity(512);
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let text = String::from_utf8_lossy(&resp).to_string();
    let status = text.lines().next().unwrap_or("");
    if !status.contains(" 204 ") && !status.contains(" 200 ") {
        bail!("Firecracker API {method} {path} failed: {text}");
    }
    Ok(status.to_string())
}
