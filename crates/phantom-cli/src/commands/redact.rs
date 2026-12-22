//! Whole-line, value-independent log scrubbing. No vault or project access.

use std::io::{self, BufWriter, Read, Write};

use phantom_core::redact::credential_spans;
use zeroize::{Zeroize, Zeroizing};

const MAX_LINE_BYTES: usize = 1024 * 1024;
const REPLACEMENT: &[u8] = b"[REDACTED]";
/// Starting size of the read buffer, and the output buffer in front of stdout.
/// The read buffer is wiped on exit, so a larger one costs every short run.
const CHUNK_BYTES: usize = 8 * 1024;

/// Redact complete lines, including a final unterminated line at EOF.
///
/// Keep a whole line across arbitrary reads: emitting partial reads would leak
/// a credential split across pipe writes. Bound memory instead of forwarding an
/// oversized line unsanitized. Byte-oriented input preserves non-UTF-8 logs.
/// This is shape detection, not a guarantee against arbitrary/encoded secrets.
///
/// Output is flushed before every read, so no sanitized line waits on later
/// input, while a fast producer costs one flush per read instead of one per
/// line.
pub fn stream(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    // `buffer[..filled]` is unread input: complete lines, then at most one
    // incomplete line. Bytes past `filled` are always zero.
    let mut buffer = Zeroizing::new(vec![0u8; CHUNK_BYTES]);
    let mut filled = 0;
    loop {
        if filled == buffer.len() {
            // An incomplete line fills the buffer. Copy into a larger one
            // rather than reallocating, so the old allocation is wiped.
            let mut larger = Zeroizing::new(vec![0u8; (filled * 2).min(MAX_LINE_BYTES + 1)]);
            larger[..filled].copy_from_slice(&buffer);
            buffer = larger;
        }
        output.flush()?;
        let count = match input.read(&mut buffer[filled..]) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let unscanned = filled;
        filled += count;

        let mut line_start = 0;
        let mut search_from = unscanned;
        while let Some(newline) = buffer[search_from..filled].iter().position(|b| *b == b'\n') {
            let line_end = search_from + newline + 1;
            write_redacted(&buffer[line_start..line_end], &mut output)?;
            line_start = line_end;
            search_from = line_end;
        }
        if count == 0 {
            // EOF: what is left is the final unterminated line.
            write_redacted(&buffer[line_start..filled], &mut output)?;
            return output.flush();
        }
        if filled - line_start > MAX_LINE_BYTES {
            return Err(oversized_line());
        }
        // Keep only the incomplete line, and wipe the lines already written.
        buffer.copy_within(line_start..filled, 0);
        buffer[filled - line_start..filled].zeroize();
        filled -= line_start;
    }
}

fn write_redacted(line: &[u8], output: &mut impl Write) -> io::Result<()> {
    if line.len() > MAX_LINE_BYTES {
        return Err(oversized_line());
    }
    let mut copied = 0;
    for span in credential_spans(line) {
        output.write_all(&line[copied..span.start])?;
        output.write_all(REPLACEMENT)?;
        copied = span.end;
    }
    output.write_all(&line[copied..])
}

fn oversized_line() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "redact input line exceeds the 1 MiB limit; split the input into lines under 1 MiB, or scan the file with `phantom check --log <path>` instead",
    )
}

pub fn run() -> anyhow::Result<()> {
    // Stdout is line-buffered by itself, which would turn every line into a
    // write call; `stream` decides when to flush instead.
    let output = BufWriter::with_capacity(CHUNK_BYTES, io::stdout().lock());
    stream(io::stdin().lock(), output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line past the bound is refused rather than forwarded unsanitized,
    /// and the refusal names a workable alternative.
    #[test]
    fn oversized_input_names_a_workable_alternative() {
        let oversized = vec![b'x'; MAX_LINE_BYTES + 1];
        let error = stream(oversized.as_slice(), Vec::new()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("1 MiB"), "{message}");
        assert!(message.contains("`phantom check --log"), "{message}");

        // Input under the bound still flows through.
        let mut out = Vec::new();
        stream(b"line one\nline two".as_slice(), &mut out).unwrap();
        assert_eq!(out, b"line one\nline two");
    }

    /// Records what has been flushed, so a reader can check it mid-stream.
    #[derive(Default)]
    struct Sink {
        pending: Vec<u8>,
        flushed: Vec<u8>,
        flushes_with_data: usize,
    }

    struct SharedSink(std::cell::RefCell<Sink>);

    impl Write for &SharedSink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().pending.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            let mut sink = self.0.borrow_mut();
            if !sink.pending.is_empty() {
                sink.flushes_with_data += 1;
                let pending = std::mem::take(&mut sink.pending);
                sink.flushed.extend_from_slice(&pending);
            }
            Ok(())
        }
    }

    /// Hands out `chunks` one read at a time. Before each read it checks that
    /// every complete line delivered so far has already been flushed.
    struct Paced<'a> {
        chunks: std::collections::VecDeque<Vec<u8>>,
        delivered: Vec<u8>,
        sink: &'a SharedSink,
    }

    impl Read for Paced<'_> {
        fn read(&mut self, target: &mut [u8]) -> io::Result<usize> {
            let newlines = |bytes: &[u8]| bytes.iter().filter(|byte| **byte == b'\n').count();
            assert_eq!(
                newlines(&self.sink.0.borrow().flushed),
                newlines(&self.delivered),
                "a complete line was still unflushed when the next read began"
            );
            let Some(mut chunk) = self.chunks.pop_front() else {
                return Ok(0);
            };
            if chunk.len() > target.len() {
                self.chunks.push_front(chunk.split_off(target.len()));
            }
            target[..chunk.len()].copy_from_slice(&chunk);
            self.delivered.extend_from_slice(&chunk);
            Ok(chunk.len())
        }
    }

    fn run_paced(chunks: Vec<Vec<u8>>) -> Sink {
        let sink = SharedSink(Default::default());
        let input = Paced {
            chunks: chunks.into(),
            delivered: Vec::new(),
            sink: &sink,
        };
        stream(input, &sink).unwrap();
        sink.0.into_inner()
    }

    /// A slow producer sees each line as soon as it is complete; a fast one,
    /// whose lines arrive together, costs one flush per read rather than one
    /// per line.
    #[test]
    fn output_is_flushed_before_each_read_not_after_each_line() {
        let slow = run_paced(vec![
            b"one\n".to_vec(),
            b"tw".to_vec(),
            b"o\nthree\n".to_vec(),
            b"tail".to_vec(),
        ]);
        assert_eq!(slow.flushed, b"one\ntwo\nthree\ntail");
        assert_eq!(slow.flushes_with_data, 3);

        let burst = b"ordinary log line\n".repeat(100);
        let fast = run_paced(vec![burst.clone(), burst.clone()]);
        assert_eq!(fast.flushed, burst.repeat(2));
        assert_eq!(fast.flushes_with_data, 2);
    }

    /// Lines longer than one read grow the buffer and shrink back to normal
    /// handling afterwards; a credential is redacted wherever the read
    /// boundaries fall, including across the buffer growth.
    #[test]
    fn long_lines_and_read_boundaries_do_not_change_the_output() {
        // Assembled at run time so the source holds no credential shape.
        let token = format!("xapp-{}", "FAKE0".repeat(10));
        let mut input = Vec::new();
        let mut expected = Vec::new();
        for padding in [0, CHUNK_BYTES - 20, CHUNK_BYTES, 3 * CHUNK_BYTES + 7, 5] {
            for (target, secret) in [(&mut input, token.as_str()), (&mut expected, "[REDACTED]")] {
                target.extend(std::iter::repeat_n(b'.', padding));
                target.extend_from_slice(format!(" token={secret} done\n").as_bytes());
            }
        }
        input.extend_from_slice(b"last line without a newline");
        expected.extend_from_slice(b"last line without a newline");

        for read_size in [1usize << 20, CHUNK_BYTES, 4099, 61] {
            let chunks = input.chunks(read_size).map(<[u8]>::to_vec).collect();
            let sink = run_paced(chunks);
            assert!(sink.flushed == expected, "read size {read_size}");
        }
    }
}
