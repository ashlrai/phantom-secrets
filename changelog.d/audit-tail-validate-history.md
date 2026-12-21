### Fixed (`phantom audit tail` and `phantom validate schedule` edge cases)

- `phantom audit tail` shows an event once it is complete. An event read while it was still being appended used to be reported as two malformed lines, or dropped without a word when `--op` or `--name` was set.
- `phantom validate schedule` refuses an interval too long to store, such as `9999999999999999h`, with the same guidance as any other bad interval. It used to overflow and save an unrelated, shorter interval.
- A damaged validation state file is now named in the error, with the step that clears it, instead of a bare parser message.
