//! Behavior contracts for `phantom mcp serve`, the stdio MCP server entry
//! point every `phantom setup`-wired client launches (`args: ["mcp", "serve"]`).
//!
//! The protocol boundary is pinned end-to-end: newline-delimited JSON-RPC on
//! stdout, nothing else on the protocol channel, a real `initialize` and
//! `tools/list` exchange, an effect-free `tools/call`, and a clean exit when
//! the host closes stdin. The standalone `phantom-mcp` binary covers its own
//! EOF path; this file covers the in-process path clients actually run.
mod common;

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(20);

struct McpChild {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<std::io::Result<Vec<u8>>>,
}

impl McpChild {
    fn send(&mut self, message: &Value) {
        let mut body = serde_json::to_vec(message).unwrap();
        body.push(b'\n');
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        stdin.write_all(&body).expect("write to MCP stdin");
        stdin.flush().expect("flush MCP stdin");
    }

    /// Read stdout lines until a JSON-RPC response for `id` arrives. Every
    /// line on the protocol channel must itself be valid JSON: a banner,
    /// warning, or half-written frame corrupts the client session.
    fn response(&mut self, id: i64) -> Value {
        let deadline = Instant::now() + DEADLINE;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| panic!("timed out waiting for MCP response {id}"));
            let line = self
                .lines
                .recv_timeout(remaining)
                .unwrap_or_else(|_| panic!("timed out waiting for MCP response {id}"))
                .expect("MCP stdout read failed");
            let message: Value = serde_json::from_slice(&line).unwrap_or_else(|e| {
                panic!(
                    "non-JSON line on MCP stdout ({e}): {}",
                    String::from_utf8_lossy(&line)
                )
            });
            if message["id"].as_i64() == Some(id) {
                assert!(
                    message.get("error").is_none(),
                    "MCP request {id} returned an error: {message}"
                );
                return message;
            }
        }
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn serve(dir: &tempfile::TempDir) -> McpChild {
    let mut command = Command::new(env!("CARGO_BIN_EXE_phantom"));
    command
        .args(["mcp", "serve"])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().expect("spawn `phantom mcp serve`");
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, lines) = channel();
    std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            match stdout.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) if send.send(Ok(line)).is_err() => break,
                Ok(_) => {}
            }
        }
    });
    McpChild {
        child,
        stdin: Some(stdin),
        lines,
    }
}

#[test]
fn mcp_serve_answers_initialize_tools_list_and_an_effect_free_call() {
    let dir = common::canonical_tempdir();
    let mut mcp = serve(&dir);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "phantom-cli-test", "version": "0.0.0"},
        }
    }));
    let initialized = mcp.response(1);
    assert!(
        initialized["result"]["serverInfo"]["name"].is_string(),
        "initialize result lacks serverInfo: {initialized}"
    );

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    }));
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    let listed = mcp.response(2);
    let tools = listed["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list result lacks a tools array: {listed}"));
    assert!(!tools.is_empty(), "tools/list returned no tools");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool without a name"))
        .collect();
    assert_eq!(
        names
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        names.len(),
        "tools/list contains duplicate tool names"
    );
    for expected in [
        "phantom_capability",
        "phantom_init",
        "phantom_status",
        "phantom_do",
    ] {
        assert!(names.contains(&expected), "tools/list omits {expected}");
    }

    // The capability card is effect-free and answers before any init or
    // vault access: a safe call for a headless smoke of tools/call.
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "phantom_capability", "arguments": {}}
    }));
    let called = mcp.response(3);
    assert_ne!(
        called["result"]["isError"].as_bool(),
        Some(true),
        "phantom_capability call failed: {called}"
    );
    assert!(
        !called["result"]["content"]
            .as_array()
            .is_none_or(Vec::is_empty)
            || called["result"].get("structuredContent").is_some(),
        "phantom_capability returned an empty result: {called}"
    );

    // A host that goes away closes stdin; the server must not linger.
    drop(mcp.stdin.take());
    let deadline = Instant::now() + DEADLINE;
    loop {
        match mcp.child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => panic!("`phantom mcp serve` outlived closed stdin: {result:?}"),
        }
    }
}

#[test]
fn mcp_serve_rejects_the_global_json_flag_as_a_usage_error() {
    let dir = common::canonical_tempdir();
    let output = Command::new(env!("CARGO_BIN_EXE_phantom"))
        .args(["--json", "mcp", "serve"])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .output()
        .expect("run `phantom --json mcp serve`");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("phantom mcp serve") && stderr.contains("no --json output"),
        "{stderr}"
    );
}
