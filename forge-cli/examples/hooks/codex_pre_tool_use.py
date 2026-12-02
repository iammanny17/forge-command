#!/usr/bin/env python3
"""Codex PreToolUse hook adapter for `forge policy check`.

Reads Codex hook JSON from stdin, inspects commands, file edits, and
apply_patch payloads via `forge policy check`, and exits 0 (ALLOW),
2 (DENY with stderr feedback), or 1 (adapter/configuration error).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

PATCH_FILE_RE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$")


def resolve_forge_bin() -> str | None:
    """Locate the `forge` binary from env, PATH, or Cargo's default bin dir."""
    env_bin = os.environ.get("FORGE_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin
    found = shutil.which("forge")
    if found:
        return found
    cargo_bin = os.path.expanduser("~/.cargo/bin/forge")
    if os.path.isfile(cargo_bin) and os.access(cargo_bin, os.X_OK):
        return cargo_bin
    return None


def normalize_target_path(raw_path: str, cwd: str) -> str:
    """Convert paths inside `cwd` to relative paths while preserving escapes."""
    if not os.path.isabs(raw_path):
        return raw_path
    real_cwd = os.path.realpath(cwd)
    real_target = os.path.realpath(raw_path)
    try:
        if os.path.commonpath([real_cwd, real_target]) == real_cwd:
            return os.path.relpath(real_target, real_cwd)
    except ValueError:
        pass
    return raw_path


def parse_apply_patch(patch_text: str) -> list[tuple[str, str | None]]:
    """Extract (file_path, added_lines_content) pairs from an apply_patch body."""
    entries: list[tuple[str, list[str]]] = []
    current_path: str | None = None
    current_lines: list[str] = []

    for line in patch_text.splitlines():
        match = PATCH_FILE_RE.match(line)
        if match:
            if current_path is not None:
                entries.append((current_path, current_lines))
            current_path = match.group(1).strip()
            current_lines = []
        elif current_path is not None and line.startswith("+") and not line.startswith("+++"):
            current_lines.append(line[1:])

    if current_path is not None:
        entries.append((current_path, current_lines))

    return [(path, "\n".join(lines) if lines else None) for path, lines in entries]


def run_policy_check(
    forge_bin: str,
    cwd: str,
    *,
    command: str | None = None,
    file_path: str | None = None,
    content: str | None = None,
) -> int:
    """Invoke `forge policy check` and forward denials/errors to stderr."""
    args = [forge_bin, "policy", "check"]
    if command:
        args.extend(["--command", command])
    if file_path:
        args.extend(["--file", normalize_target_path(file_path, cwd)])
    if content is not None:
        args.extend(["--content", content])

    if len(args) == 3:
        return 0

    result = subprocess.run(args, cwd=cwd, text=True, capture_output=True)
    if result.returncode != 0:
        sys.stderr.write(result.stderr or result.stdout or "forge: policy check failed\n")
        return 2 if result.returncode == 2 else 1
    return 0


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        return 0

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"forge hook: invalid JSON on stdin: {exc}\n")
        return 1

    cwd = payload.get("cwd") or os.getcwd()
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except json.JSONDecodeError:
            tool_input = {"patch": tool_input}
    if not isinstance(tool_input, dict):
        return 0

    forge_bin = resolve_forge_bin()
    if not forge_bin:
        sys.stderr.write(
            "forge hook: `forge` binary not found in PATH or ~/.cargo/bin/forge\n"
        )
        return 1

    patch_text = tool_input.get("patch") or tool_input.get("input")
    if isinstance(patch_text, str) and "*** " in patch_text:
        for path, added_content in parse_apply_patch(patch_text):
            code = run_policy_check(
                forge_bin, cwd, file_path=path, content=added_content
            )
            if code != 0:
                return code
        return 0

    command = tool_input.get("command") or tool_input.get("cmd")
    file_path = tool_input.get("file_path") or tool_input.get("path") or tool_input.get("file")
    content = (
        tool_input.get("content")
        if tool_input.get("content") is not None
        else tool_input.get("new_string", tool_input.get("text"))
    )

    return run_policy_check(
        forge_bin,
        cwd,
        command=str(command) if command else None,
        file_path=str(file_path) if file_path else None,
        content=str(content) if content is not None else None,
    )


if __name__ == "__main__":
    sys.exit(main())
