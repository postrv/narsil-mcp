#!/usr/bin/env bash
# Exercise release discovery without downloading or installing anything.
set -eu

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
installer="$script_dir/../install.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=../install.sh
source "$installer"

check_version() {
    local name="$1" response="$2" expected="$3" curl_status="${4:-0}" actual
    actual=$(
        curl() { printf '%s\n' "$response"; return "$curl_status"; }
        get_latest_version
    )
    if [ "$actual" != "$expected" ]; then
        printf 'FAIL %s: expected <%s>, got <%s>\n' "$name" "$expected" "$actual" >&2
        return 1
    fi
    printf 'PASS %s\n' "$name"
}

release_url="https://github.com/$REPO/releases/tag"
check_version stable "$release_url/v1.7.1" v1.7.1
check_version prerelease "$release_url/v1.8.0-rc.2" v1.8.0-rc.2
check_version wrong-repo 'https://github.com/example/other/releases/tag/v9.9.9' ''
check_version invalid-tag "$release_url/v1.2" ''
check_version unexpected-path "$release_url/v1.2.3/other" ''
check_version missing-release '' ''
check_version failed-request "$release_url/v1.7.1" '' 22

# Stub installation and exercise the actual main control flow.
(
    uname() { case "$1" in -s) echo MINGW64_NT ;; -m) echo x86_64 ;; esac; }
    get_latest_version() { echo v1.8.0; }
    configure_path() { :; }
    configure_ide() { :; }
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    LOCALAPPDATA="$work"
    curl() { printf '%s' "$2" > "$work/request"; return 22; }
    install_from_source() {
        test "$2" = v1.8.0
        test "$IS_WINDOWS" = true
        test "$BINARY_NAME" = narsil-mcp.exe
    }
    main >/dev/null
    test "$(cat "$work/request")" = "https://github.com/$REPO/releases/download/v1.8.0/narsil-mcp-v1.8.0-windows-x86_64.zip"
    test "$(ask_features <<<2)" = frontend
)

# Verify a release archive before replacing a working command.
(
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    INSTALL_DIR="$work/bin"
    mkdir -p "$work/release" "$INSTALL_DIR"
    version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$script_dir/../Cargo.toml" | head -n 1)
    binary="$work/release/narsil-mcp"
    if [ -n "${NARSIL_INSTALLER_TEST_BINARY:-}" ]; then
        cp "$NARSIL_INSTALLER_TEST_BINARY" "$binary"
    else
        printf '#!/bin/sh\nprintf "narsil-mcp %s\\n"\n' "$version" > "$binary"
    fi
    chmod +x "$binary"
    archive="narsil-mcp-v$version-linux-x86_64.tar.gz"
    (cd "$work/release" && tar -czf "$archive" narsil-mcp)
    curl() {
        local url="$2" output="$4"
        cp "$work/release/${url##*/}" "$output"
    }
    printf 'previous command' > "$INSTALL_DIR/narsil-mcp"
    printf '%064d  %s\n' 0 "$archive" > "$work/release/$archive.sha256"
    if install_binary linux-x86_64 "v$version" >/dev/null 2>&1; then
        echo 'Corrupt archive was accepted' >&2
        exit 1
    fi
    test "$(cat "$INSTALL_DIR/narsil-mcp")" = 'previous command'
    digest=$(shasum -a 256 "$work/release/$archive" | cut -d ' ' -f 1 | tr '[:lower:]' '[:upper:]')
    # Accept a digest-only sidecar with CRLF, or with no trailing newline.
    printf '%s\r\n' "$digest" > "$work/release/$archive.sha256"
    install_binary linux-x86_64 "v$version" >/dev/null
    printf '%s' "$digest" > "$work/release/$archive.sha256"
    install_binary linux-x86_64 "v$version" >/dev/null
    test "$("$INSTALL_DIR/narsil-mcp" --version)" = "narsil-mcp $version"
    printf 'PASS verified archive and preserved previous command on failure\n'
)

(
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    INSTALL_DIR="$work/configured bin"
    mkdir -p "$INSTALL_DIR"
    printf 'old command' > "$INSTALL_DIR/$BINARY_NAME"
    curl() { return 22; }
    cargo() {
        printf '%s\n' "$@" > "$work/cargo.args"
        local root=''
        while [ "$#" -gt 0 ]; do
            case "$1" in --root) root=$2; shift ;; esac
            shift
        done
        test -n "$root" || return 1
        mkdir -p "$root/bin"
        printf '#!/bin/sh\necho "narsil-mcp %s"\n' "${fixture_version:-1.8.0}" > "$root/bin/$BINARY_NAME"
        chmod +x "$root/bin/$BINARY_NAME"
    }
    install_binary linux-x86_64 v1.8.0 >/dev/null
    grep -Fxq '=1.8.0' "$work/cargo.args"
    grep -Fxq -- '--locked' "$work/cargo.args"
    if grep -Fxq -- '--git' "$work/cargo.args"; then exit 1; fi
    test "$("$INSTALL_DIR/$BINARY_NAME" --version)" = 'narsil-mcp 1.8.0'
    fixture_version=0.0.1
    if install_binary linux-x86_64 v1.8.0 >/dev/null 2>&1; then exit 1; fi
    test "$("$INSTALL_DIR/$BINARY_NAME" --version)" = 'narsil-mcp 1.8.0'
    printf 'PASS source fallback installs the exact release at the configured path\n'
)
