#!/usr/bin/env bash
# Install a local Windows release ZIP through Git Bash.
set -eu

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source-path=SCRIPTDIR
# shellcheck source=../install.sh
source "$script_dir/../install.sh"

binary=${1:?Pass the path to the Windows executable}
version=$(awk -F '"' '/^version = / {print "v" $2; exit}' "$script_dir/../Cargo.toml")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
LOCALAPPDATA=$(cygpath -aw "$work/Local AppData")
detect_platform
[[ $IS_WINDOWS == true && $LOCALAPPDATA == *\\* ]]

archive="narsil-mcp-${version}-${platform}.zip"
cp "$binary" "$work/$BINARY_NAME"
(
    cd "$work"
    cmake -E tar cf "$archive" --format=zip "$BINARY_NAME"
    sha256sum "$archive" > "$archive.sha256"
)
curl() { cp "$work/${2##*/}" "$4"; }
install_from_source() { echo 'Unexpected source fallback' >&2; return 1; }

install_binary "$platform" "$version"
installed="$INSTALL_DIR/$BINARY_NAME"
cmp "$binary" "$installed"

printf 'corrupt' >> "$work/$archive"
if install_binary "$platform" "$version" > "$work/failure.log" 2>&1; then
    echo 'Accepted a corrupted Windows release archive' >&2
    exit 1
fi
grep -Fq 'Release archive checksum mismatch' "$work/failure.log"
cmp "$binary" "$installed"
reported=$("$installed" --version)
test "${reported%$'\r'}" = "narsil-mcp ${version#v}"
printf 'PASS Git Bash installed the Windows release ZIP and preserved it after a checksum failure\n'
