#!/usr/bin/env bash
# Install the CLI and run the documented first commands.
# README install is the release archive, not an npm package.
# `source` builds with cargo install --path. `release` uses the latest
# published GitHub release for this runner. CI Gate does not call this.
set -euo pipefail

smoke_commands() {
  local bin="$1"
  "$bin" --help >/dev/null
  local everyday empty
  everyday="$(mktemp -d)"
  printf 'PORT=3000\n' > "$everyday/.env"
  (cd "$everyday" && "$bin" init)
  empty="$(mktemp -d)"
  (cd "$empty" && "$bin" init --empty)
}

install_source() {
  local root="${1:?install root}"
  # These installers run in command substitutions, where Bash clears errexit.
  # Return explicitly on failure so an old binary cannot pass the smoke test.
  cargo install --path crates/phantom-cli --locked --bin phantom --root "$root" --force >&2 || return
  if [ -x "$root/bin/phantom.exe" ]; then
    printf '%s\n' "$root/bin/phantom.exe"
  else
    printf '%s\n' "$root/bin/phantom"
  fi
}

release_archive() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os-$arch" in
    Linux-x86_64) printf '%s\n' phantom-x86_64-unknown-linux-gnu.tar.gz ;;
    Linux-aarch64) printf '%s\n' phantom-aarch64-unknown-linux-gnu.tar.gz ;;
    Darwin-arm64) printf '%s\n' phantom-aarch64-apple-darwin.tar.gz ;;
    Darwin-x86_64) printf '%s\n' phantom-x86_64-apple-darwin.tar.gz ;;
    *x86_64|*amd64) printf '%s\n' phantom-x86_64-pc-windows-msvc.zip ;;
    *aarch64*|*arm64*) printf '%s\n' phantom-aarch64-pc-windows-msvc.zip ;;
    *) echo "no published archive for $os-$arch" >&2; return 1 ;;
  esac
}

# Fail fast. -f makes HTTP errors a non-zero exit, -L follows the release
# redirect, and --retry covers a dropped connection. The status and URL go to
# the step log; the token never does.
http_get() {
  local url="$1" dest="$2"
  local -a hdr=()
  # Only the releases API is rate-limited anonymously. Asset downloads stay
  # public. An empty token must not be sent as a bearer header.
  if [ -n "${GITHUB_TOKEN:-}" ] && [[ "$url" == https://api.github.com/* ]]; then
    hdr=(-H "Accept: application/vnd.github+json" -H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi
  local code=""
  # macOS ships Bash 3.2, where expanding an empty array under `set -u` is an
  # "unbound variable" error. Asset downloads send no header, so guard it.
  code="$(curl -fSL --retry 3 --silent --show-error -o "$dest" -w '%{http_code}' ${hdr[@]+"${hdr[@]}"} "$url")" || {
    echo "::error::download failed HTTP ${code:-000} ${url}" >&2
    return 1
  }
}

install_release() {
  local root="${1:?install root}"
  local archive tag url dir
  archive="$(release_archive)" || return
  dir="$(mktemp -d)" || return
  local meta="${dir}/release.json"
  http_get "https://api.github.com/repos/${GITHUB_REPOSITORY}/releases/latest" "$meta" || return
  tag="$(node -e 'const j=JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8")); if(!j.tag_name) process.exit(1); process.stdout.write(j.tag_name);' "$meta")" || {
    echo "::error::releases/latest has no tag_name" >&2
    return 1
  }
  url="https://github.com/${GITHUB_REPOSITORY}/releases/download/${tag}/${archive}"
  local sums="${dir}/SHA256SUMS"
  http_get "$url" "$dir/$archive" || return
  http_get "https://github.com/${GITHUB_REPOSITORY}/releases/download/${tag}/SHA256SUMS" "$sums" || return
  node --input-type=module -e '
    import { createHash } from "node:crypto";
    import { readFileSync } from "node:fs";
    const name = process.argv[1];
    const sums = readFileSync(process.argv[2], "utf8");
    const got = createHash("sha256").update(readFileSync(process.argv[3])).digest("hex");
    const line = sums.split(/\r?\n/).find((row) => row.split(/\s+/).slice(1).join(" ").replace(/^\*/, "") === name);
    const expected = line ? line.split(/\s+/)[0].toLowerCase() : "";
    if (!expected || expected !== got) {
      process.stderr.write(`::error::SHA256SUMS mismatch for ${name}\n`);
      process.exit(1);
    }
  ' "$archive" "$sums" "$dir/$archive" || return
  mkdir -p "$root" || return
  case "$archive" in
    *.zip)
      # Git Bash tar is GNU tar and rejects a zip ("This does not look like a
      # tar archive"). unzip, then Windows bsdtar, both extract zip.
      if ! unzip -q -o "$dir/$archive" -d "$root"; then
        if [ -x /c/Windows/System32/tar.exe ]; then
          /c/Windows/System32/tar.exe -xf "$dir/$archive" -C "$root" || return
        else
          echo "::error::could not extract ${url}" >&2
          return 1
        fi
      fi
      ;;
    *)
      tar -xzf "$dir/$archive" -C "$root" || {
        echo "::error::could not extract ${url}" >&2
        return 1
      }
      ;;
  esac
  if [ -x "$root/phantom.exe" ]; then
    printf '%s\n' "$root/phantom.exe"
  else
    printf '%s\n' "$root/phantom"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  mode="${1:?source or release}"
  root="${2:?install root}"
  export PHANTOM_VAULT_PASSPHRASE="${PHANTOM_VAULT_PASSPHRASE:-ci-install-smoke}"
  case "$mode" in
    source) bin="$(install_source "$root")" ;;
    release) bin="$(install_release "$root")" ;;
    *) echo "unknown mode $mode" >&2; exit 2 ;;
  esac
  smoke_commands "$bin"
fi
