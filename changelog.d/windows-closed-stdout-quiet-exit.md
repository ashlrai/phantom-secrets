### Fixed (closed stdout on Windows)

- On Windows, `phantom status | <reader that exits early>` (and any other command that writes to stdout with an explicit write) now ends quietly with exit 141 once the reader closes the pipe, as on macOS and Linux, instead of printing "The pipe is being closed. (os error 232)" and exiting 1. A broken pipe to anything other than stdout is still reported as an error.
