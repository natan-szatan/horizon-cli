//! Unix Domain Socket IPC protocol between the HORIZON CLI and the detached
//! process supervisor. Messages are newline-delimited JSON objects.

use horizon_core::error::{HorizonError, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Status,
    SubscribeLogs {
        #[serde(default)]
        from_start: bool,
    },
    Stop {
        #[serde(default)]
        force: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessStatus {
    pub session_id: String,
    pub instance_id: String,
    pub instance: String,
    pub state: String,
    pub pid: Option<u32>,
    pub pid_starttime: Option<u64>,
    pub supervisor_pid: Option<u32>,
    pub supervisor_starttime: Option<u64>,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub mode: Option<String>,
    pub game_dir: Option<String>,
    pub hlog_path: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Pong { pid: u32 },
    Status(ProcessStatus),
    LogLine { line: String },
    LogEnd { reason: String },
    Stopping { message: String },
    Ok { message: String },
    Error { message: String },
}

pub fn write_message<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<()> {
    let mut data = serde_json::to_vec(msg)?;
    data.push(b'\n');
    writer.write_all(&data)?;
    writer.flush()?;
    Ok(())
}

/// Read one JSON line. Returns Ok(None) on clean EOF.
pub fn read_message<R: BufRead, T: serde::de::DeserializeOwned>(reader: &mut R) -> Result<Option<T>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let msg = serde_json::from_str(trimmed)
        .map_err(|e| HorizonError::Process(format!("invalid IPC message: {e}")))?;
    Ok(Some(msg))
}

/// Send a single request and wait for a single response.
pub fn send_request(socket: &Path, request: &Request, timeout: Duration) -> Result<Response> {
    let stream = UnixStream::connect(socket)
        .map_err(|e| HorizonError::Process(format!("cannot connect to supervisor socket {}: {e}", socket.display())))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let mut writer = stream
        .try_clone()
        .map_err(|e| HorizonError::Process(format!("socket clone failed: {e}")))?;
    write_message(&mut writer, request)?;
    let mut reader = BufReader::new(stream);
    read_message::<_, Response>(&mut reader)?
        .ok_or_else(|| HorizonError::Process("supervisor closed the connection without a response".into()))
}

/// Send a request and stream responses until the connection ends, `on_msg`
/// returns false, or the supervisor signals LogEnd.
pub fn request_stream<F: FnMut(Response) -> bool>(
    socket: &Path,
    request: &Request,
    on_msg: F,
) -> Result<()> {
    let stream = UnixStream::connect(socket)
        .map_err(|e| HorizonError::Process(format!("cannot connect to supervisor socket {}: {e}", socket.display())))?;
    stream.set_read_timeout(None).ok();
    let mut writer = stream
        .try_clone()
        .map_err(|e| HorizonError::Process(format!("socket clone failed: {e}")))?;
    write_message(&mut writer, request)?;
    let mut reader = BufReader::new(stream);
    let mut on_msg = on_msg;
    while let Some(msg) = read_message::<_, Response>(&mut reader)? {
        let end = matches!(msg, Response::LogEnd { .. } | Response::Error { .. });
        if !on_msg(msg) || end {
            break;
        }
    }
    Ok(())
}

/// Quick liveness probe for a supervisor socket.
pub fn socket_alive(socket: &Path) -> bool {
    if !socket.exists() {
        return false;
    }
    match send_request(socket, &Request::Ping, Duration::from_millis(500)) {
        Ok(Response::Pong { .. }) => true,
        _ => false,
    }
}

/// Read one line from a generic reader with a hard size limit (supervisor side).
pub fn read_limited_line<R: BufRead>(reader: &mut R, max: usize) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut take = reader.take(max as u64);
    let n = take.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if !buf.ends_with(b"\n") && buf.len() >= max {
        return Err(HorizonError::Process("IPC line exceeds size limit".into()));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| HorizonError::Process("IPC message is not valid UTF-8".into()))
}

/// Parse a single limited line into a message (helper for server connections).
pub fn parse_message<T: serde::de::DeserializeOwned>(line: &str) -> Result<T> {
    serde_json::from_str(line.trim()).map_err(|e| HorizonError::Process(format!("invalid IPC message: {e}")))
}

#[allow(dead_code)]
fn _unused(_: fn(&mut dyn Read)) {}
