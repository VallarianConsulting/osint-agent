"""Subprocess runner behind an interface. Missing binaries are reported, not fatal."""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class Completed:
    argv: list
    exit_code: int
    stdout: str
    stderr: str


class Runner:
    def available(self, binary: str) -> bool:
        raise NotImplementedError

    def run(self, argv: list, timeout: int) -> Completed:
        raise NotImplementedError


class SystemRunner(Runner):
    def available(self, binary: str) -> bool:
        return shutil.which(binary) is not None

    def run(self, argv: list, timeout: int) -> Completed:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return Completed(argv, p.returncode, p.stdout, p.stderr)


class FakeRunner(Runner):
    """Test double: answers are supplied, nothing is executed."""

    def __init__(self, available_binaries=(), answers=None):
        self.available_binaries = set(available_binaries)
        self.answers = dict(answers or {})
        self.calls = []

    def available(self, binary: str) -> bool:
        return binary in self.available_binaries

    def run(self, argv: list, timeout: int) -> Completed:
        self.calls.append(list(argv))
        out = self.answers.get(argv[0], "")
        return Completed(list(argv), 0, out, "")
