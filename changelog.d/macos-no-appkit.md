### Changed (macOS launch no longer loads AppKit)
- `phantom reveal --copy` and its delayed clear now use the system `pbcopy`/`pbpaste` on macOS instead of the `arboard` crate, so the macOS binary no longer links AppKit, CoreGraphics and Foundation. Other platforms still use `arboard`.
