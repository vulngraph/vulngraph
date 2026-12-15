#!/bin/sh
# Installs the vulngraph CLI from GitHub Releases.
#
#   curl -fsSL https://github.com/vulngraph/vulngraph/releases/latest/download/install.sh | sh
#
# VULNGRAPH_VERSION        release tag to install (default: the latest release)
# VULNGRAPH_INSTALL_DIR    install directory (default: /usr/local/bin if writable, else ~/.local/bin)
# VULNGRAPH_INSTALL_DRY_RUN=1 (or --dry-run)  print the download URL and install directory, download nothing
#
# The tarball is checked against checksums.txt. When cosign is on PATH, the
# signature on checksums.txt is verified too. No sudo is used.
set -eu

REPO="vulngraph/vulngraph"
BASE="https://github.com/${REPO}/releases"

dry_run="${VULNGRAPH_INSTALL_DRY_RUN:-0}"
for arg in "$@"; do
	case "$arg" in
	--dry-run) dry_run=1 ;;
	*)
		echo "install.sh: unknown argument: $arg" >&2
		exit 2
		;;
	esac
done

fail() {
	echo "install.sh: $*" >&2
	exit 1
}

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) fail "unsupported OS $(uname -s); release binaries are for linux and darwin" ;;
esac

case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) fail "unsupported architecture $(uname -m); release binaries are for amd64 and arm64" ;;
esac

tag="${VULNGRAPH_VERSION:-}"
if [ -n "$tag" ]; then
	case "$tag" in v*) ;; *) tag="v$tag" ;; esac
	download="${BASE}/download/${tag}"
else
	download="${BASE}/latest/download"
fi

# Asset names carry the version, so the latest release's tag is read from the
# redirect of /releases/latest.
if [ -z "$tag" ]; then
	if [ "$dry_run" = 1 ]; then
		tag="<latest>"
	else
		tag=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${BASE}/latest") || fail "could not look up the latest release"
		tag="${tag##*/}"
	fi
fi
version="${tag#v}"
archive="vulngraph_${version}_${os}_${arch}.tar.gz"

if [ -n "${VULNGRAPH_INSTALL_DIR:-}" ]; then
	dest="$VULNGRAPH_INSTALL_DIR"
elif [ -w /usr/local/bin ]; then
	dest=/usr/local/bin
else
	dest="$HOME/.local/bin"
fi

if [ "$dry_run" = 1 ]; then
	echo "would download ${download}/${archive}"
	echo "would verify against ${download}/checksums.txt"
	echo "would install to ${dest}/vulngraph"
	exit 0
fi

command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v tar >/dev/null 2>&1 || fail "tar is required"
if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
	sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
else
	fail "sha256sum or shasum is required"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "Downloading ${archive} (${tag})"
curl -fsSL -o "${tmp}/${archive}" "${download}/${archive}" || fail "download failed: ${download}/${archive}"
curl -fsSL -o "${tmp}/checksums.txt" "${download}/checksums.txt" || fail "download failed: ${download}/checksums.txt"

if ! command -v cosign >/dev/null 2>&1; then
	echo "cosign not found: skipped signature verification (the sha256 check still runs)"
elif ! curl -fsSL -o "${tmp}/checksums.txt.bundle" "${download}/checksums.txt.bundle"; then
	echo "this release has no signature bundle: skipped signature verification (the sha256 check still runs)"
else
	cosign verify-blob \
		--bundle "${tmp}/checksums.txt.bundle" \
		--certificate-identity-regexp "^https://github.com/${REPO}/\.github/workflows/release\.yaml@refs/tags/" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		"${tmp}/checksums.txt" >/dev/null 2>&1 || fail "cosign signature verification of checksums.txt failed"
	echo "Verified the cosign signature on checksums.txt"
fi

want=$(grep "  ${archive}\$" "${tmp}/checksums.txt" | cut -d ' ' -f 1)
[ -n "$want" ] || fail "${archive} is not listed in checksums.txt"
got=$(sha256 "${tmp}/${archive}")
[ "$want" = "$got" ] || fail "checksum mismatch for ${archive}: want ${want}, got ${got}"
echo "Verified sha256 ${got}"

tar -xzf "${tmp}/${archive}" -C "$tmp" vulngraph
mkdir -p "$dest"
install -m 0755 "${tmp}/vulngraph" "${dest}/vulngraph" || fail "could not write to ${dest}; set VULNGRAPH_INSTALL_DIR to a writable directory"

echo "Installed ${dest}/vulngraph"
case ":${PATH}:" in
*":${dest}:"*) ;;
*) echo "Note: ${dest} is not on your PATH; add it to run \`vulngraph\`." ;;
esac
