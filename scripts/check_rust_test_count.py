#!/usr/bin/env python3
"""Run the full macOS Rust suites and enforce their measured passing-test baselines."""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


BASELINES = {"default": 1136, "features": 1299}
FEATURES = "native,neural,graph"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
TARGET = re.compile(r"^\s*(Running (?:unittests |(?:tests|benches|examples)/).+ \(.+\)|Doc-tests \S+)\s*$")
START = re.compile(r"^running (\d+) tests?\s*$")
RESULT = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out;"
)


@dataclass
class Harness:
    name: str
    planned: int | None = None
    result: re.Match | None = None

    def passed(self) -> int:
        if self.result is None or self.planned is None:
            raise ValueError(f"Missing test summary for {self.name}")
        status, *numbers = self.result.groups()
        passed, failed, ignored, measured, filtered = map(int, numbers)
        if status != "ok" or failed or filtered or passed + ignored + measured != self.planned:
            raise ValueError(f"Incomplete or failed test run for {self.name}")
        return passed


def count_suite(lines):
    harnesses = []
    for line in lines:
        line = ANSI.sub("", line.rstrip("\r\n"))
        heading = TARGET.match(line)
        if heading:
            harnesses.append(Harness(heading[1]))
        elif harnesses:
            harness = harnesses[-1]
            start = START.match(line)
            if start and harness.planned is None:
                harness.planned = int(start[1])
            result = RESULT.match(line)
            if result:
                # Subprocess fixtures can emit their own summary. The outer
                # harness reports last, after all of its test cases complete.
                harness.result = result
    if not any(h.name.startswith("Running ") for h in harnesses):
        raise ValueError("Missing Cargo test targets")
    docs = [h for h in harnesses if h.name.startswith("Doc-tests ")]
    if not docs:
        raise ValueError("Missing doctests from the full suite")
    return sum(h.passed() for h in harnesses), sum(h.passed() for h in docs), len(harnesses)


def check_log(name, minimum, lines):
    try:
        passed, docs, targets = count_suite(lines)
    except ValueError as error:
        print(f"{name} test count failed: {error}", file=sys.stderr)
        return 1
    print(f"{name}: {passed} passed across {targets} Cargo targets, including {docs} doctests (minimum {minimum}).")
    return 0 if passed >= minimum else 1


def run_suite(name, minimum, command):
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as log:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace") as process:
            for line in process.stdout:
                print(line, end="", flush=True)
                log.write(line)
            status = process.wait()
        if status:
            return status if status > 0 else 128 - status
        log.seek(0)
        return check_log(name, minimum, log)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("configuration", choices=["default", "features", "both"], default="both", nargs="?")
    parser.add_argument("--log", type=Path, help="Check a complete saved Cargo log instead of running tests")
    args = parser.parse_args()
    if args.log:
        if args.configuration == "both":
            parser.error("Choose the matching configuration when checking one log")
        with args.log.open(encoding="utf-8", errors="replace") as source:
            return check_log(args.configuration, BASELINES[args.configuration], source)
    names = BASELINES if args.configuration == "both" else [args.configuration]
    for name in names:
        command = ["cargo", "test", "--locked", "--no-fail-fast", "--color", "never"]
        if name == "features":
            command += ["--features", FEATURES]
        status = run_suite(name, BASELINES[name], command + ["--", "--test-threads=1"])
        if status:
            return status
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
