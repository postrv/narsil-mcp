#!/usr/bin/env python3
"""Install the packed npm candidate against a local copy of its real release asset."""
import argparse
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading
import zipfile


def test_install(binary, npm_cli, expected_major):
    package = Path(__file__).resolve().parents[1] / "npm"
    version = json.loads((package / "package.json").read_text())["version"]
    npm = ["node", str(npm_cli)]
    npm_version = subprocess.check_output([*npm, "--version"], text=True).strip()
    major = int(npm_version.split(".", 1)[0])
    if expected_major is not None and major != expected_major:
        raise RuntimeError(f"Expected npm {expected_major}, got {npm_version} ({npm_cli})")
    platform, arch = json.loads(subprocess.check_output(
        ["node", "-p", "JSON.stringify([process.platform,process.arch])"], text=True))
    target = {"darwin": "macos", "win32": "windows", "linux": "linux"}[platform]
    machine = {"x64": "x86_64", "arm64": "aarch64"}[arch]
    windows = platform == "win32"
    executable = "narsil-mcp.exe" if windows else "narsil-mcp"
    ext = "zip" if windows else "tar.gz"
    with tempfile.TemporaryDirectory(prefix="narsil-npm-install-") as tmp:
        root = Path(tmp)
        archive = root / f"narsil-mcp-v{version}-{target}-{machine}.{ext}"
        if windows:
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as out:
                out.write(binary, executable)
        else:
            with tarfile.open(archive, "w:gz", compresslevel=1) as out:
                out.add(binary, executable, recursive=False)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        checksum = root / (archive.name + ".sha256")
        checksum.write_bytes(f"{digest.upper()}  {archive.name}".encode("ascii"))
        subprocess.run([*npm, "pack", "--ignore-scripts", "--pack-destination", str(root)],
                       check=True, cwd=package, stdout=subprocess.DEVNULL)
        packed = root / f"narsil-mcp-{version}.tgz"
        # The untagged binary is unavailable from GitHub. Redirect only its exact
        # archive and checksum URLs to a local HTTP fixture, preserving npm's
        # script permission policy and the unmodified package/installer bytes.
        paths = [f"/postrv/narsil-mcp/releases/download/v{version}/{name}" for name in (archive.name, checksum.name)]
        class Registry(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/narsil-mcp":
                    manifest = json.loads((package / "package.json").read_text())
                    integrity = base64.b64encode(hashlib.sha512(packed.read_bytes()).digest()).decode()
                    manifest["dist"] = {"tarball": f"http://127.0.0.1:{self.server.server_port}/narsil-mcp/-/{packed.name}",
                                        "integrity": "sha512-" + integrity}
                    doc = json.dumps({"name": "narsil-mcp", "dist-tags": {"latest": version},
                                      "versions": {version: manifest}}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(doc)))
                    self.end_headers()
                    self.wfile.write(doc)
                else:
                    if self.path == "/narsil-mcp/-/" + packed.name:
                        self.path = "/" + packed.name
                    super().do_GET()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), lambda *a, **kw:
            Registry(*a, directory=str(root), **kw))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            shim = root / "fixture.cjs"
            shim.write_text("""
const https = require('node:https');
const http = require('node:http');
const original = https.get;
const routes = new Set(%s);
https.get = function(url, options, callback) {
  const dest = new URL(url);
  if (dest.hostname === 'github.com' && routes.has(dest.pathname)) {
    return http.get('http://127.0.0.1:%d/' + dest.pathname.split('/').pop(), options, callback);
  }
  return original.apply(this, arguments);
};
""" % (json.dumps(paths), server.server_port))
            env = dict(os.environ, NODE_OPTIONS='--require ' + json.dumps(str(shim)),
                       npm_config_cache=str(root / "cache"), npm_config_userconfig=str(root / "npmrc"),
                       npm_config_globalconfig=str(root / "global-npmrc"))
            opts = ["--allow-scripts=narsil-mcp"] if major >= 12 else []
            def install(prefix, check):
                return subprocess.run([*npm, "install", "-g", "--registry", f"http://127.0.0.1:{server.server_port}", "--no-audit", "--no-fund",
                                       "--prefix", str(prefix), *opts, "narsil-mcp"], env=env, check=check)
            prefix = root / "global"
            install(prefix, True)
            entry = prefix / "narsil-mcp.cmd" if windows else prefix / "bin" / executable
            result = subprocess.check_output([str(entry), "--version"], text=True).strip()
            if result != f"narsil-mcp {version}":
                raise RuntimeError(f"installed command returned {result!r}")
            checksum.write_text("0" * 64 + "\n")
            if install(root / "bad", False).returncode == 0:
                raise RuntimeError("installer accepted an incorrect archive digest")
            print(f"PASS npm {npm_version} installed {result}; corrupt archive rejected")
        finally:
            server.shutdown()
            worker.join()
            server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--npm-cli", type=Path, default=os.environ.get("npm_execpath"))
    parser.add_argument("--expect-npm-major", type=int, help="Fail if the selected npm CLI has a different major version")
    args = parser.parse_args()
    binary = args.binary.with_suffix(".exe") if os.name == "nt" else args.binary
    test_install(binary.resolve(strict=True), args.npm_cli.resolve(strict=True), args.expect_npm_major)
