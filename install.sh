#!/bin/sh
# vibecheck installer.
#
#   curl -fsSL https://raw.githubusercontent.com/Selahattinozdmr/vibecheck/main/install.sh | sh
#
# Environment variables:
#   VIBECHECK_VERSION      version to install, without the leading "v"
#                          (default: the latest release)
#   VIBECHECK_INSTALL_DIR  directory to install into
#                          (default: /usr/local/bin, falling back to ~/.local/bin)
#
# Downloads the release archive for this OS/arch, verifies it against the
# release's checksums.txt, and installs a single static binary. No sudo unless
# /usr/local/bin is not writable and no user-writable fallback exists.

set -eu

REPO="Selahattinozdmr/vibecheck"
BINARY="vibecheck"

say() { printf '%s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

need() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required but was not found in PATH"
}

need uname
need tar
need curl
need mktemp

# --- platform detection -----------------------------------------------------
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  darwin|linux) ;;
  *) die "unsupported OS '$os' (vibecheck ships darwin and linux builds)" ;;
esac

arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) die "unsupported architecture '$arch'" ;;
esac

# --- version ------------------------------------------------------------------
version=${VIBECHECK_VERSION:-}
if [ -z "$version" ]; then
  latest=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\{0,1\}\([^"]*\)".*/\1/p' \
    | head -n 1)
  [ -n "$latest" ] || die "could not determine the latest release; set VIBECHECK_VERSION manually"
  version=$latest
fi
version=${version#v}

# --- download -----------------------------------------------------------------
archive="${BINARY}_${version}_${os}_${arch}.tar.gz"
base="https://github.com/${REPO}/releases/download/v${version}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading vibecheck v${version} (${os}/${arch})"
curl -fsSL "${base}/${archive}" -o "${tmp}/${archive}" \
  || die "download failed: ${base}/${archive}"

# --- checksum -----------------------------------------------------------------
if curl -fsSL "${base}/checksums.txt" -o "${tmp}/checksums.txt" 2>/dev/null; then
  expected=$(grep " ${archive}\$" "${tmp}/checksums.txt" | awk '{print $1}')
  if [ -n "$expected" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      actual=$(sha256sum "${tmp}/${archive}" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
      actual=$(shasum -a 256 "${tmp}/${archive}" | awk '{print $1}')
    else
      actual=""
      say "warning: no sha256 tool found, skipping checksum verification"
    fi
    if [ -n "$actual" ] && [ "$actual" != "$expected" ]; then
      die "checksum mismatch for ${archive} (expected ${expected}, got ${actual})"
    fi
  fi
else
  say "warning: checksums.txt unavailable for v${version}, skipping verification"
fi

tar -xzf "${tmp}/${archive}" -C "$tmp" || die "could not extract ${archive}"
chmod +x "${tmp}/${BINARY}"

# --- install ------------------------------------------------------------------
dest=${VIBECHECK_INSTALL_DIR:-}
if [ -z "$dest" ]; then
  if [ -w /usr/local/bin ] 2>/dev/null; then
    dest=/usr/local/bin
  else
    dest="${HOME}/.local/bin"
  fi
fi

mkdir -p "$dest" 2>/dev/null || die "could not create ${dest}; set VIBECHECK_INSTALL_DIR"
if [ ! -w "$dest" ]; then
  die "${dest} is not writable; re-run with VIBECHECK_INSTALL_DIR pointing at a writable directory"
fi

mv "${tmp}/${BINARY}" "${dest}/${BINARY}"
say "installed ${dest}/${BINARY}"

case ":${PATH}:" in
  *":${dest}:"*) ;;
  *) say "note: ${dest} is not in your PATH — add it to your shell profile" ;;
esac

"${dest}/${BINARY}" --version 2>/dev/null || true
say "run 'vibecheck scan .' inside a project to start."
