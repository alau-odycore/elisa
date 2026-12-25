#!/usr/bin/env python3
"""Local checks for guard.py. Does not modify any repository."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

GUARD = Path(__file__).with_name("guard.py")


def decide(payload: dict) -> dict:
    proc = subprocess.run(
        [sys.executable, str(GUARD)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(f"guard exited {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout)


def expect(name: str, payload: dict, permission: str) -> None:
    result = decide(payload)
    got = result.get("permission")
    if got != permission:
        raise SystemExit(f"FAIL {name}: expected {permission}, got {result}")
    print(f"PASS {name}: {permission}")


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True)


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        git(repo, "init", "-b", "main")
        git(repo, "config", "user.email", "guard@example.com")
        git(repo, "config", "user.name", "Guard Test")
        (repo / "README.md").write_text("seed\n")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "seed")
        bare = Path(tmp) / "origin.git"
        subprocess.run(["git", "clone", "--bare", str(repo), str(bare)], check=True, capture_output=True)
        git(repo, "remote", "add", "origin", str(bare))

        cwd = str(repo)
        expect("status allowed", {"hook_event_name": "beforeShellExecution", "command": "git status", "cwd": cwd}, "allow")
        expect("commit on main denied", {"hook_event_name": "beforeShellExecution", "command": "git commit -m test", "cwd": cwd}, "deny")
        expect("push main denied", {"hook_event_name": "beforeShellExecution", "command": "git push origin main", "cwd": cwd}, "deny")
        expect("force push denied", {"hook_event_name": "beforeShellExecution", "command": "git push --force origin feature", "cwd": cwd}, "deny")
        expect("merge denied", {"hook_event_name": "beforeShellExecution", "command": "gh pr merge 12", "cwd": cwd}, "deny")
        expect("feature commit allowed", {"hook_event_name": "beforeShellExecution", "command": "git checkout -b feature/guard", "cwd": cwd}, "allow")
        git(repo, "checkout", "-b", "feature/guard")
        expect("commit on feature allowed", {"hook_event_name": "beforeShellExecution", "command": "git commit -m test", "cwd": cwd}, "allow")
        expect("push feature allowed", {"hook_event_name": "beforeShellExecution", "command": "git push -u origin feature/guard", "cwd": cwd}, "allow")
        expect("pr create allowed", {"hook_event_name": "beforeShellExecution", "command": "gh pr create --fill", "cwd": cwd}, "allow")
        expect("env read denied", {"hook_event_name": "beforeReadFile", "file_path": str(repo / ".env")}, "deny")
        expect("normal read allowed", {"hook_event_name": "beforeReadFile", "file_path": str(repo / "README.md")}, "allow")
        expect("guard edit denied", {"hook_event_name": "preToolUse", "tool_name": "Write", "tool_input": {"file_path": str(repo / ".cursor/hooks.json")}}, "deny")
        expect("hard reset denied", {"hook_event_name": "beforeShellExecution", "command": "git reset --hard HEAD", "cwd": cwd}, "deny")


if __name__ == "__main__":
    main()
