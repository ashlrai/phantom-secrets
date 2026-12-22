//! Value-free workbench projection of untrusted audit NDJSON on stdin or a followed file.
//!
//! Schema 1 deliberately excludes names, mappings, context, and arbitrary text.
//! This is a projection, not HMAC verification or evidence of authenticity.
//! Follow cursors resume after a complete line; mismatched file identity or
//! prefix restarts at byte zero (duplicates are possible after a reset). Rotation
//! follows the current path, so unread events in renamed files are not recovered.
//! Prefix validation uses bounded memory and reads the consumed prefix each poll.
use std::io::{self, BufRead, Write};

const MAX_RECORD: usize = 64 * 1024;

pub(crate) fn run(
    follow: Option<std::path::PathBuf>,
    cursor: Option<String>,
) -> anyhow::Result<()> {
    if let Some(path) = follow {
        return follow_file(&path, cursor.as_deref());
    }
    emit(io::stdin().lock(), io::stdout().lock())?;
    Ok(())
}

/// Consume newline-terminated records with bounded memory. An unterminated
/// final record is never emitted, even when its JSON happens to be valid.
fn emit(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let mut record = Vec::new();
    let mut oversized = false;
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            return output.flush();
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(chunk.len(), |index| index + 1);
        if !oversized {
            if record.len() + consumed > MAX_RECORD {
                record.clear();
                oversized = true;
            } else {
                record.extend_from_slice(&chunk[..consumed]);
            }
        }
        input.consume(consumed);
        if newline.is_some() {
            if !oversized {
                project(&record, &mut output, None)?;
            }
            record.clear();
            oversized = false;
        }
    }
}

fn project(record: &[u8], output: &mut impl Write, cursor: Option<String>) -> io::Result<()> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(record) else {
        return Ok(());
    };
    let (Some(seq), Some(ts), Some(op)) = (
        value.get("seq").and_then(|v| v.as_u64()),
        value.get("ts").and_then(|v| v.as_u64()),
        value.get("op").and_then(|v| v.as_str()),
    ) else {
        return Ok(());
    };
    // Return static labels only: never serialize a source string, including an
    // unknown operation. Adding fields requires a deliberate schema review.
    let operation = match op {
        "vault.store" => "vault.store",
        "vault.retrieve" => "vault.retrieve",
        "vault.delete" => "vault.delete",
        "cloud.push" => "cloud.push",
        "cloud.pull" => "cloud.pull",
        "proxy.response_leak" => "proxy.response_leak",
        _ => "unknown",
    };
    let mut event = serde_json::json!({
        "schema_version": 1,
        "type": "phantom.audit",
        "seq": seq,
        "ts": ts,
        "operation": operation,
    });
    if let Some(cursor) = cursor {
        event["cursor"] = cursor.into();
    }
    serde_json::to_writer(&mut *output, &event)?;
    output.write_all(b"\n")?;
    output.flush()
}

// Cursors contain only a version, file identity, byte offset and prefix digest.
// Source fields and paths never enter the cursor. Prefix validation also detects
// truncate-and-regrow between polls. No cursor is an authenticity claim.
#[derive(serde::Serialize, serde::Deserialize)]
struct Cursor {
    version: u8,
    identity: String,
    offset: u64,
    digest: String,
}

fn identity(metadata: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}", metadata.dev(), metadata.ino())
    }
    #[cfg(not(unix))]
    {
        format!("{:?}", metadata.created().ok())
    }
}

/// A `--cursor` that was not printed by `--follow` (or was edited). Names the
/// source of a valid cursor and the way to start without one.
const INVALID_CURSOR: &str = "invalid audit cursor: pass a cursor printed by `phantom audit feed --follow` for this same file, or omit --cursor to follow without a resume point";

fn parse_cursor(raw: &str) -> anyhow::Result<Cursor> {
    anyhow::ensure!(raw.len() <= 1024, INVALID_CURSOR);
    hex::decode(raw)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Cursor>(&bytes).ok())
        .filter(|c| c.version == 1 && c.digest.len() == 64 && c.identity.len() <= 128)
        .ok_or_else(|| anyhow::anyhow!(INVALID_CURSOR))
}

fn follow_file(path: &std::path::Path, resume: Option<&str>) -> anyhow::Result<()> {
    let mut cursor = resume.map(parse_cursor).transpose()?;
    let mut output = io::stdout().lock();
    loop {
        poll(path, &mut cursor, &mut output)?;
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// One `--follow` pass: emit every complete record after `cursor`, advancing
/// it past each. A missing file is not an error (it may not exist yet).
fn poll(
    path: &std::path::Path,
    cursor: &mut Option<Cursor>,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    anyhow::ensure!(metadata.is_file(), "audit feed requires a regular file");
    let id = identity(&metadata);
    let mut input = io::BufReader::new(file);
    let mut hash = Sha256::new();
    let mut offset = 0;
    if let Some(previous) = cursor.as_ref() {
        if previous.identity == id && previous.offset <= metadata.len() {
            let mut remaining = previous.offset;
            let mut buffer = [0; 8192];
            while remaining > 0 {
                let limit = remaining.min(buffer.len() as u64) as usize;
                let count = input.read(&mut buffer[..limit])?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                remaining -= count as u64;
            }
            if remaining == 0 && hex::encode(hash.clone().finalize()) == previous.digest {
                offset = previous.offset;
            }
        }
    }
    if offset == 0 {
        use std::io::Seek;
        input.rewind()?;
        hash = Sha256::new();
    }
    let mut record = Vec::new();
    let mut oversized = false;
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(chunk.len(), |index| index + 1);
        hash.update(&chunk[..count]);
        offset += count as u64;
        if !oversized {
            if record.len() + count > MAX_RECORD {
                record.clear();
                oversized = true;
            } else {
                record.extend_from_slice(&chunk[..count]);
            }
        }
        input.consume(count);
        if newline.is_some() {
            let next = Cursor {
                version: 1,
                identity: id.clone(),
                offset,
                digest: hex::encode(hash.clone().finalize()),
            };
            if !oversized {
                project(
                    &record,
                    output,
                    Some(hex::encode(serde_json::to_vec(&next)?)),
                )?;
            }
            *cursor = Some(next);
            record.clear();
            oversized = false;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One `--follow` pass over `path`, parsed into its JSON events.
    fn follow_once(path: &std::path::Path, cursor: &mut Option<Cursor>) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        poll(path, cursor, &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn seqs(events: &[serde_json::Value]) -> Vec<u64> {
        events.iter().map(|e| e["seq"].as_u64().unwrap()).collect()
    }

    fn record(seq: u64) -> String {
        format!("{{\"seq\":{seq},\"ts\":{seq},\"op\":\"vault.store\",\"name\":\"KEY_{seq}\"}}\n")
    }

    fn append(path: &std::path::Path, text: &str) {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }

    /// Each pass emits only records completed since the last one; a record
    /// still being written is held back until its newline arrives.
    #[test]
    fn follow_emits_each_complete_record_once_across_passes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut cursor = None;

        // Not created yet: no output, no error, nothing resumed.
        assert!(follow_once(&path, &mut cursor).is_empty());
        assert!(cursor.is_none());

        let third = record(3);
        append(
            &path,
            &format!("{}{}{}", record(1), record(2), &third[..10]),
        );
        assert_eq!(seqs(&follow_once(&path, &mut cursor)), [1, 2]);

        append(&path, &third[10..]);
        assert_eq!(seqs(&follow_once(&path, &mut cursor)), [3]);
        assert!(follow_once(&path, &mut cursor).is_empty(), "replayed");
    }

    /// The cursor printed with an event resumes after that event in a new
    /// process, and carries no audit field or path.
    #[test]
    fn a_printed_cursor_resumes_after_its_event_and_is_value_free() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        append(&path, &format!("{}{}", record(1), record(2)));
        let first = follow_once(&path, &mut None);
        let printed = first[0]["cursor"].as_str().unwrap().to_string();

        append(&path, &record(3));
        let mut resumed = Some(parse_cursor(&printed).unwrap());
        assert_eq!(seqs(&follow_once(&path, &mut resumed)), [2, 3]);

        let decoded: serde_json::Value =
            serde_json::from_slice(&hex::decode(&printed).unwrap()).unwrap();
        let mut keys: Vec<&str> = decoded
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["digest", "identity", "offset", "version"]);
        for leaked in ["KEY_1", "vault.store", "audit.log"] {
            assert!(!decoded.to_string().contains(leaked), "{leaked} in cursor");
        }
    }

    /// A cursor whose prefix no longer matches (the log was rewritten in
    /// place) or that belongs to another file restarts at byte zero rather
    /// than skipping events.
    #[test]
    fn a_rewritten_or_different_file_restarts_from_the_beginning() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        append(&path, &format!("{}{}", record(1), record(2)));
        let mut cursor = None;
        follow_once(&path, &mut cursor);
        let stale = serde_json::to_vec(cursor.as_ref().unwrap()).unwrap();

        // Same file, different bytes before the cursor (truncate and regrow).
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        append(&path, &format!("{}{}{}", record(7), record(8), record(9)));
        assert_eq!(seqs(&follow_once(&path, &mut cursor)), [7, 8, 9]);

        let other = dir.path().join("other.log");
        append(&other, &format!("{}{}", record(1), record(2)));
        let mut foreign = Some(serde_json::from_slice::<Cursor>(&stale).unwrap());
        assert_eq!(seqs(&follow_once(&other, &mut foreign)), [1, 2]);
    }

    #[test]
    fn follow_refuses_a_path_that_is_not_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let error = poll(dir.path(), &mut None, &mut Vec::new()).unwrap_err();
        assert!(
            error.to_string().contains("requires a regular file"),
            "{error}"
        );
    }

    #[test]
    fn malformed_cursor_is_refused_with_next_step() {
        // The cursor is rejected before the file is opened, so the path is never read.
        let path = std::path::Path::new("/nonexistent/phantom-audit-cursor-test.log");
        for raw in ["zz", "00"] {
            let message = follow_file(path, Some(raw)).unwrap_err().to_string();
            assert!(
                message.starts_with("invalid audit cursor: pass a cursor"),
                "{message}"
            );
            assert!(
                message.contains("`phantom audit feed --follow`"),
                "{message}"
            );
            assert!(message.contains("omit --cursor"), "{message}");
        }
    }

    fn feed(input: &[u8]) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        emit(input, &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn projection_carries_only_the_fixed_value_free_fields() {
        let events = feed(
            br#"{"seq":7,"ts":1700000000,"op":"vault.retrieve","name":"OPENAI_API_KEY","value":"sk-leak","ctx":{"a":1}}
"#,
        );
        assert_eq!(
            events,
            vec![serde_json::json!({
                "schema_version": 1,
                "type": "phantom.audit",
                "seq": 7,
                "ts": 1700000000,
                "operation": "vault.retrieve",
            })]
        );
    }

    #[test]
    fn unknown_operations_are_labelled_without_echoing_the_source_string() {
        let events = feed(b"{\"seq\":1,\"ts\":2,\"op\":\"secret-looking-op-sk-123\"}\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["operation"], "unknown");
        assert!(!events[0].to_string().contains("sk-123"));
    }

    #[test]
    fn invalid_incomplete_and_mistyped_records_are_skipped_not_fatal() {
        let events = feed(
            b"not json\n\
              {\"seq\":1,\"ts\":2}\n\
              {\"seq\":-1,\"ts\":2,\"op\":\"vault.store\"}\n\
              {\"seq\":1.5,\"ts\":2,\"op\":\"vault.store\"}\n\
              {\"seq\":3,\"ts\":4,\"op\":\"vault.store\"}\n",
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["seq"], 3);
    }

    #[test]
    fn an_unterminated_final_record_is_never_emitted() {
        let events = feed(
            b"{\"seq\":1,\"ts\":2,\"op\":\"cloud.push\"}\n{\"seq\":2,\"ts\":3,\"op\":\"cloud.pull\"}",
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["operation"], "cloud.push");
    }

    #[test]
    fn an_oversized_record_is_dropped_and_the_next_one_still_flows() {
        let mut input = format!(
            "{{\"seq\":1,\"ts\":2,\"op\":\"vault.store\",\"pad\":\"{}\"}}\n",
            "x".repeat(MAX_RECORD)
        )
        .into_bytes();
        input.extend_from_slice(b"{\"seq\":2,\"ts\":3,\"op\":\"vault.delete\"}\n");
        let events = feed(&input);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["seq"], 2);
    }

    #[test]
    fn a_record_split_across_reads_is_reassembled() {
        // A 1-byte buffer forces every record to arrive in many chunks.
        let reader = std::io::BufReader::with_capacity(
            1,
            &b"{\"seq\":9,\"ts\":8,\"op\":\"proxy.response_leak\"}\n"[..],
        );
        let mut out = Vec::new();
        emit(reader, &mut out).unwrap();
        let line: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(line["operation"], "proxy.response_leak");
    }
}
