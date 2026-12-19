//! A closed stdout is a normal end, not a crash.
//!
//! `phantom list | head` closes the pipe once `head` has its lines. Rust
//! ignores SIGPIPE, so the next write to stdout fails with EPIPE: `println!`
//! then panics ("failed printing to stdout: Broken pipe"), which used to end
//! the process with exit 101 and a panic message, and an explicit `write!`
//! returned the error, which `main` printed as a failure.
//!
//! Both are recognised here and turned into a quiet exit with
//! [`BROKEN_PIPE_EXIT`]. The SIGPIPE disposition itself is left alone: making
//! it fatal again would also make a write to a closed socket kill the proxy
//! that `phantom exec` runs in-process, and would change what `exec` passes
//! on to the command it starts. Only stdout counts: a broken pipe to a child
//! process or a socket is still an error.

use std::any::Any;
use std::io;

/// Exit status after the reader of stdout went away: 128 + SIGPIPE (13), what
/// a shell reports for a command SIGPIPE ended, so `set -o pipefail` scripts
/// see the same status they would for any other Unix tool.
pub const BROKEN_PIPE_EXIT: i32 = 141;

/// The prefix std puts on the panic a failed `print!`/`println!` raises.
const STDOUT_PRINT_PANIC: &str = "failed printing to stdout: ";

/// OS errors that mean "the reader of this pipe is gone", as std reports them.
fn broken_pipe_os_errors() -> Vec<io::Error> {
    #[cfg(unix)]
    {
        vec![io::Error::from_raw_os_error(libc::EPIPE)]
    }
    #[cfg(windows)]
    {
        // ERROR_NO_DATA ("The pipe is being closed") is what a write to a
        // pipe whose reader closed fails with; ERROR_BROKEN_PIPE is its peer.
        vec![
            io::Error::from_raw_os_error(232),
            io::Error::from_raw_os_error(109),
        ]
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

/// Whether a panic payload is std's "failed printing to stdout" panic for a
/// broken pipe. The OS error text is built from the same error std formats,
/// so it does not depend on the platform's wording.
pub fn is_stdout_broken_pipe_panic(payload: &(dyn Any + Send)) -> bool {
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied());
    let Some(detail) = message.and_then(|m| m.strip_prefix(STDOUT_PRINT_PANIC)) else {
        return false;
    };
    broken_pipe_os_errors()
        .iter()
        .any(|error| detail == error.to_string())
}

/// Whether `error` is a write to stdout that failed because its reader went
/// away: a broken-pipe I/O error in the chain, and stdout itself closed. The
/// second check keeps a broken pipe to anything else a real error.
pub fn is_stdout_broken_pipe_error(error: &anyhow::Error) -> bool {
    has_broken_pipe(error) && stdout_reader_gone()
}

/// Whether a broken-pipe I/O error is anywhere in `error`'s chain.
fn has_broken_pipe(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io_error| io_error.kind() == io::ErrorKind::BrokenPipe)
    })
}

/// Whether nothing reads stdout any more.
#[cfg(unix)]
fn stdout_reader_gone() -> bool {
    reader_gone(libc::STDOUT_FILENO)
}

/// Whether the read end of the pipe (or socket) `fd` writes to is closed.
#[cfg(unix)]
fn reader_gone(fd: libc::c_int) -> bool {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: one valid pollfd, a zero timeout; poll only reports state.
    let ready = unsafe { libc::poll(&mut descriptor, 1, 0) };
    ready > 0 && descriptor.revents & (libc::POLLERR | libc::POLLHUP) != 0
}

/// Whether nothing reads stdout any more.
#[cfg(windows)]
fn stdout_reader_gone() -> bool {
    use std::os::windows::io::AsRawHandle;
    reader_gone(io::stdout().as_raw_handle())
}

/// Whether the read end of the pipe `handle` writes to is closed.
///
/// Windows has no `poll` for pipes, but a write to a pipe whose reader has
/// closed fails before any data is looked at, so a zero-byte write asks the
/// question without sending anything: it fails with ERROR_NO_DATA ("The pipe
/// is being closed") once the reader is gone, and succeeds while one is still
/// attached. Only pipes are probed; a console or a file always has a "reader".
#[cfg(windows)]
fn reader_gone(handle: std::os::windows::io::RawHandle) -> bool {
    use std::io::Write;
    use std::mem::ManuallyDrop;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};

    if handle.is_null() {
        return false;
    }
    // SAFETY: GetFileType only reads the handle's type; an invalid handle
    // reports FILE_TYPE_UNKNOWN.
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
        return false;
    }
    // SAFETY: the handle stays owned by its owner (std's stdout, or the
    // caller): ManuallyDrop keeps this borrowed `File` from closing it.
    let mut pipe = ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(handle) });
    match pipe.write(&[]) {
        Ok(written) => {
            debug_assert_eq!(written, 0);
            false
        }
        Err(error) => broken_pipe_os_errors()
            .iter()
            .any(|known| known.raw_os_error() == error.raw_os_error()),
    }
}

/// Elsewhere there is no cheap way to ask whether stdout's reader is gone, so
/// a returned broken-pipe error cannot be tied to stdout and stays an error (it
/// may come from a child process or a socket). Only the `println!` panic,
/// which names stdout itself, becomes the quiet exit there.
#[cfg(not(any(unix, windows)))]
fn stdout_reader_gone() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panic_text(detail: &str) -> Box<dyn Any + Send> {
        Box::new(format!("{STDOUT_PRINT_PANIC}{detail}"))
    }

    #[test]
    fn recognises_the_stdout_broken_pipe_panic() {
        for error in broken_pipe_os_errors() {
            assert!(is_stdout_broken_pipe_panic(&*panic_text(
                &error.to_string()
            )));
        }
    }

    #[test]
    fn ignores_other_panics() {
        let other_os_error = io::Error::from_raw_os_error(5).to_string();
        assert!(!is_stdout_broken_pipe_panic(&*panic_text(&other_os_error)));
        assert!(!is_stdout_broken_pipe_panic(&*Box::new(
            "index out of bounds"
        )));
        let stderr = format!("failed printing to stderr: {}", broken_pipe_os_errors()[0]);
        assert!(!is_stdout_broken_pipe_panic(&*Box::new(stderr)));
        assert!(!is_stdout_broken_pipe_panic(&*Box::new(42_u8)));
    }

    #[test]
    fn an_error_without_a_broken_pipe_is_not_one() {
        let error = anyhow::Error::from(io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(!is_stdout_broken_pipe_error(&error));
        let error = anyhow::anyhow!("plain failure");
        assert!(!is_stdout_broken_pipe_error(&error));
    }

    #[test]
    fn finds_a_broken_pipe_returned_through_context() {
        // What `writeln!(stdout, ...)?` hands back once the reader is gone.
        let error = anyhow::Error::from(io::Error::from(io::ErrorKind::BrokenPipe))
            .context("print the secret list");
        assert!(has_broken_pipe(&error));
        let error = anyhow::Error::from(io::Error::from(io::ErrorKind::ConnectionReset))
            .context("forward the request");
        assert!(!has_broken_pipe(&error));
    }

    #[test]
    fn a_broken_pipe_while_stdout_is_still_read_stays_an_error() {
        // This process's stdout still has a reader (cargo, a terminal or a
        // file), so the broken pipe came from somewhere else: no quiet exit.
        let error = anyhow::Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert!(!is_stdout_broken_pipe_error(&error));
    }

    #[cfg(unix)]
    #[test]
    fn reader_gone_tracks_the_read_end() {
        use std::os::fd::AsRawFd;
        let (reader, writer) = std::io::pipe().expect("create a pipe");
        assert!(!reader_gone(writer.as_raw_fd()));
        drop(reader);
        assert!(reader_gone(writer.as_raw_fd()));
    }

    #[cfg(windows)]
    #[test]
    fn reader_gone_tracks_the_read_end() {
        use std::os::windows::io::AsRawHandle;
        let (reader, writer) = std::io::pipe().expect("create a pipe");
        assert!(!reader_gone(writer.as_raw_handle()));
        drop(reader);
        assert!(reader_gone(writer.as_raw_handle()));
    }

    #[cfg(windows)]
    #[test]
    fn a_file_is_never_a_gone_reader() {
        use std::os::windows::io::AsRawHandle;
        let file = tempfile::tempfile().expect("create a temp file");
        assert!(!reader_gone(file.as_raw_handle()));
    }
}
