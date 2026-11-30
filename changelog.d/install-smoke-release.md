### Fixed (install smoke release download)

- macOS and Windows install smokes authenticate the releases API read and
  extract the published zip with unzip. The download fails fast with the
  HTTP status and asset URL, and the bytes are checked against `SHA256SUMS`.
