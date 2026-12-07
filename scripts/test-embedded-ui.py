#!/usr/bin/env python3
"""Open the packaged UI from a fresh client and retrieve its referenced assets."""
from html.parser import HTMLParser
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
from urllib.parse import urljoin


class Assets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.styles = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.styles.append(attrs["href"])


def smoke(binary):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        project = root / "project"
        project.mkdir()
        (project / "lib.rs").write_text("pub fn fixture() {}")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        url = f"http://127.0.0.1:{port}/"
        proc = subprocess.Popen([str(binary), "--repos", str(project), "--http", "--http-port", str(port)],
                                env=dict(os.environ, NARSIL_DATA_HOME=str(root / "profile")),
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 60
            while True:
                try:
                    with urlopen(url, timeout=3) as resp:
                        assert resp.headers.get_content_type() == "text/html"
                        html = resp.read().decode()
                    break
                except OSError:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(.1)
            assets = Assets()
            assets.feed(html)
            assert assets.scripts and assets.styles, html
            for asset in assets.scripts + assets.styles:
                with urlopen(urljoin(url, asset), timeout=5) as resp:
                    assert resp.headers.get_content_type() != "text/html" and resp.read(), asset
            print("PASS embedded HTML, JavaScript and stylesheet from installed binary")
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    smoke(Path(sys.argv[1]).resolve(strict=True))
