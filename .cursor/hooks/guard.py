#!/usr/bin/env python3
"""Cursor permission hook. Reads one hook event on stdin and returns a decision.

Blocks destructive commands, trunk commits and pushes, merges, secret-file
access, and edits to these guard files. Exit 0 with JSON. A deny is also
returned as permission "deny".
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

PROTECTED_BRANCHES = {"main", "master", "prod", "production"}

SECRET_NAME_RE = re.compile(
    r"""(?ix)
    (^|/)\.env($|\.)
    | (^|/)credentials\.json$
    | (^|/)secrets?\.(json|ya?ml|toml)$
    | \.pem$
    | \.key$
    | \.p12$
    | \.pfx$
    | \.keystore$
    | (^|/)id_rsa
    | (^|/)id_ed25519
    | (^|/)id_ecdsa
    | service-account.*\.json$
    """
)

SECRET_DIR_RE = re.compile(
    r"""(?x)
    (^|/)\.ssh(/|$)
    | (^|/)\.aws(/|$)
    | (^|/)\.config/gh/hosts\.yml$
    """
)

GUARD_PATH_RE = re.compile(r"(^|/)\.cursor/hooks\.json$|(^|/)\.cursor/hooks(/|$)")

SHELL_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"git\s+push\b[^|;&]*\s(-f|--force)(\s|$)", re.I), "force-push is blocked"),
    (re.compile(r"git\s+push\b[^|;&]*--force-with-lease", re.I), "force-with-lease push is blocked"),
    (re.compile(r"git\s+push\b[^|;&]*\s\+\S+", re.I), "force-push via a + refspec is blocked"),
    (re.compile(r"git\s+push\b[^|;&]*--mirror\b", re.I), "git push --mirror is blocked"),
    (re.compile(r"git\s+push\b[^|;&]*--delete\b", re.I), "deleting a remote branch is blocked"),
    (re.compile(r"git\s+reset\b[^|;&]*--hard", re.I), "git reset --hard is blocked"),
    (re.compile(r"git\s+clean\b[^|;&]*(-f|--force)", re.I), "git clean -f is blocked"),
    (re.compile(r"git\s+branch\b[^|;&]*\s-D(\s|$)", re.I), "git branch -D is blocked"),
    (re.compile(r"git\s+branch\b[^|;&]*--delete\s+--force", re.I), "forced branch deletion is blocked"),
    (re.compile(r"git\s+checkout\b[^|;&]*\s--\s", re.I), "git checkout -- is blocked"),
    (re.compile(r"git\s+restore\b[^|;&]*(\s\.(\s|$)|--staged\s+\.)", re.I), "discarding the working tree is blocked"),
    (re.compile(r"--no-verify\b", re.I), "skipping git hooks is blocked"),
    (re.compile(r"--no-gpg-sign\b", re.I), "skipping commit signing is blocked"),
    (re.compile(r"commit\.gpgsign\s*=\s*false", re.I), "skipping commit signing is blocked"),
    (re.compile(r"git\s+commit\b[^|;&]*--amend\b", re.I), "git commit --amend is blocked"),
    (re.compile(r"git\s+filter-branch\b", re.I), "git filter-branch is blocked"),
    (re.compile(r"git\s+filter-repo\b", re.I), "git filter-repo is blocked"),
    (re.compile(r"git\s+remote\s+(remove|rm|set-url)\b", re.I), "changing git remotes is blocked"),
    (re.compile(r"git\s+tag\b[^|;&]*\s-d(\s|$)", re.I), "deleting git tags is blocked"),
    (re.compile(r"git\s+update-ref\b[^|;&]*\s-d(\s|$)", re.I), "deleting git refs is blocked"),
    (re.compile(r"\bgh\s+pr\s+merge\b", re.I), "merging a pull request is blocked"),
    (re.compile(r"\borigin\s+pr\s+merge\b", re.I), "merging a pull request is blocked"),
    (re.compile(r"\bgh\s+repo\s+delete\b", re.I), "deleting a repository is blocked"),
    (re.compile(r"\bgh\s+release\s+delete\b", re.I), "deleting a release is blocked"),
    (re.compile(r"\bnpm\s+publish\b", re.I), "npm publish is blocked"),
    (re.compile(r"\byarn\s+publish\b", re.I), "yarn publish is blocked"),
    (re.compile(r"\bpnpm\s+publish\b", re.I), "pnpm publish is blocked"),
    (re.compile(r"\bcargo\s+publish\b", re.I), "cargo publish is blocked"),
    (re.compile(r"\btwine\s+upload\b", re.I), "twine upload is blocked"),
    (re.compile(r"\bgem\s+push\b", re.I), "gem push is blocked"),
    (re.compile(r"\bpoetry\s+publish\b", re.I), "poetry publish is blocked"),
    (re.compile(r"\bfly\s+deploy\b", re.I), "fly deploy is blocked"),
    (re.compile(r"\bvercel\b[^|;&]*--prod\b", re.I), "vercel production deploy is blocked"),
    (re.compile(r"\bnetlify\s+deploy\b[^|;&]*--prod\b", re.I), "netlify production deploy is blocked"),
    (re.compile(r"\bgcloud\s+(run|app)\s+deploy\b", re.I), "gcloud deploy is blocked"),
    (re.compile(r"\bkubectl\s+(apply|delete|replace|patch)\b", re.I), "kubectl mutation is blocked"),
    (re.compile(r"\bheroku\s+(deploy|releases:create)\b", re.I), "heroku deploy is blocked"),
    (re.compile(r"\bwrangler\s+deploy\b", re.I), "wrangler deploy is blocked"),
    (re.compile(r"\bdocker\s+push\b", re.I), "docker push is blocked"),
    (re.compile(r"\bpodman\s+push\b", re.I), "podman push is blocked"),
    (re.compile(r"\bsudo\b", re.I), "sudo is blocked"),
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/(\s|$)", re.I), "rm -rf / is blocked"),
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+~/?(\s|$)", re.I), "rm -rf ~ is blocked"),
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+\$HOME(\s|$|/)", re.I), "rm -rf $HOME is blocked"),
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+\*(\s|$)", re.I), "rm -rf * is blocked"),
    (re.compile(r"\bchmod\s+-R\s+0?777\b", re.I), "chmod -R 777 is blocked"),
    (re.compile(r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b", re.I), "SQL DROP is blocked"),
    (re.compile(r"\bTRUNCATE\s+(TABLE\s+)?\w+", re.I), "SQL TRUNCATE is blocked"),
    (re.compile(r"\bDELETE\s+FROM\s+[\w.\"`]+\s*(;|$)", re.I), "SQL DELETE without WHERE is blocked"),
    (
        re.compile(r"\b(curl|wget|nc|ncat|netcat|scp|sftp)\b[^|;&]*[\s@=/]\.env(\b|\.)", re.I),
        "sending .env over the network is blocked",
    ),
    (
        re.compile(r"\b(curl|wget|nc|ncat|netcat|scp)\b[^|;&]*\b(id_rsa|id_ed25519|id_ecdsa)\b", re.I),
        "sending an SSH private key over the network is blocked",
    ),
    (re.compile(r">\s*/dev/tcp/", re.I), "raw network egress via /dev/tcp is blocked"),
]


def deny(message: str) -> dict:
    return {
        "permission": "deny",
        "user_message": message,
        "agent_message": message + " Ask the user before retrying a blocked action.",
    }


def allow() -> dict:
    return {"permission": "allow"}


def run_git(cwd: str, args: list[str], timeout: int = 5) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", cwd, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception:
        return None
    if out.returncode != 0:
        return None
    return out.stdout.strip()


def current_branch(cwd: str) -> str:
    branch = run_git(cwd, ["symbolic-ref", "--short", "HEAD"])
    if branch:
        return branch
    branch = run_git(cwd, ["rev-parse", "--abbrev-ref", "HEAD"])
    return branch or ""


def has_commits(cwd: str) -> bool:
    return run_git(cwd, ["rev-parse", "--verify", "HEAD"]) is not None


def remote_branch_exists(cwd: str, branch: str) -> bool:
    out = run_git(cwd, ["ls-remote", "--heads", "origin", branch], timeout=8)
    if out is None:
        # Fail closed: if the remote cannot be checked, treat the branch as present.
        return True
    return bool(out)


def resolve_git_cwd(command: str, cwd: str, workspace: str) -> str:
    match = re.search(r"git\s+-C\s+['\"]?([^'\"\s;&|]+)", command)
    if not match:
        match = re.search(r"(?:^|[;&|]\s*|\s)cd\s+['\"]?([^'\"\s;&|]+)", command)
    if not match:
        return cwd or workspace
    path = match.group(1)
    if os.path.isabs(path):
        return path
    base = cwd or workspace or os.getcwd()
    return os.path.normpath(os.path.join(base, path))


def push_targets_protected(command: str, cwd: str) -> str | None:
    if not re.search(r"\bgit\s+push\b", command, re.I):
        return None
    # Explicit destination: git push origin main, HEAD:main, refs/heads/main
    explicit = re.search(
        r"git\s+push\b[^|;&]*[\s:](main|master|prod|production)(\s|$)",
        command,
        re.I,
    )
    if explicit:
        return explicit.group(1).lower()
    # Bare push uses the current branch.
    if re.search(r"git\s+push\b(\s+(-u|--set-upstream))?\s*(origin)?\s*$", command.strip(), re.I) or re.search(
        r"git\s+push\b(\s+-u)?\s+origin\s+HEAD\s*$", command.strip(), re.I
    ):
        branch = current_branch(cwd).lower()
        if branch in PROTECTED_BRANCHES:
            return branch
    return None


def dirty_secret_files(cwd: str) -> list[str]:
    status = run_git(cwd, ["status", "--porcelain"])
    if not status:
        return []
    hits: list[str] = []
    for line in status.splitlines():
        if len(line) < 4:
            continue
        path = line[3:].strip().split(" -> ")[-1]
        if is_secret_path(path):
            hits.append(path)
    return hits


def is_secret_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    return bool(SECRET_NAME_RE.search(normalized) or SECRET_DIR_RE.search(normalized))


def is_guard_path(path: str) -> bool:
    return bool(GUARD_PATH_RE.search(path.replace("\\", "/")))


def evaluate_shell(command: str, cwd: str, workspace: str) -> str | None:
    if not command.strip():
        return None

    fork = re.search(r"([\w:]+)\s*\(\)\s*\{([^}]*)\}", command)
    if fork:
        name, body = fork.group(1), fork.group(2)
        if re.search(rf"{re.escape(name)}\s*\|\s*{re.escape(name)}", body) and "&" in body:
            return "fork-bomb pattern is blocked"

    for pattern, reason in SHELL_RULES:
        if pattern.search(command):
            return reason

    git_cwd = resolve_git_cwd(command, cwd, workspace)
    branch = current_branch(git_cwd)

    if re.search(r"\bgit\s+merge\b", command, re.I) and branch.lower() in PROTECTED_BRANCHES:
        return f"merging into {branch} is blocked; open a pull request and leave the merge to the user"

    target = push_targets_protected(command, git_cwd)
    if target:
        if remote_branch_exists(git_cwd, target):
            return f"direct push to {target} is blocked; push a feature branch and open a pull request"
        # First push that creates the remote branch is allowed so a new repo can be seeded.

    if branch.lower() in PROTECTED_BRANCHES and has_commits(git_cwd):
        if re.search(r"\bgit\s+commit\b", command, re.I):
            return f"committing on {branch} is blocked; create a feature branch first"
        if re.search(r"\bgit\s+add\b", command, re.I):
            return f"staging on {branch} is blocked; create a feature branch first"

    if re.search(r"\bgit\s+add\s+(-A|--all|\.)\b", command, re.I):
        hits = dirty_secret_files(git_cwd)
        if hits:
            return "blanket git add is blocked because secret-looking files are dirty: " + ", ".join(hits)

    # Shell reads of secret files.
    if re.search(r"\b(cat|less|more|head|tail|sed|awk|grep|rg|cp|mv|base64)\b", command, re.I):
        for token in re.findall(r"(?:^|[\s=])([^\s;&|]+)", command):
            cleaned = token.strip("'\"")
            if is_secret_path(cleaned):
                return f"reading or copying a secret file is blocked: {cleaned}"

    return None


def tool_path(tool_input: dict) -> str:
    for key in ("file_path", "path", "target_file", "filePath"):
        value = tool_input.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def evaluate(payload: dict) -> dict:
    event = payload.get("hook_event_name") or ""
    workspace_roots = payload.get("workspace_roots") or []
    workspace = workspace_roots[0] if workspace_roots else os.getcwd()

    if event == "beforeShellExecution" or (
        event == "preToolUse" and payload.get("tool_name") in {"Shell", "Bash"}
    ):
        command = payload.get("command") or ""
        tool_input = payload.get("tool_input") or {}
        if not command and isinstance(tool_input, dict):
            command = tool_input.get("command") or ""
        cwd = payload.get("cwd") or ""
        if not cwd and isinstance(tool_input, dict):
            cwd = tool_input.get("working_directory") or tool_input.get("cwd") or ""
        reason = evaluate_shell(command, cwd or workspace, workspace)
        return deny(reason) if reason else allow()

    if event == "beforeReadFile" or (event == "preToolUse" and payload.get("tool_name") == "Read"):
        path = payload.get("file_path") or ""
        tool_input = payload.get("tool_input") or {}
        if not path and isinstance(tool_input, dict):
            path = tool_path(tool_input)
        if path and is_secret_path(path):
            return deny(f"reading a secret file is blocked: {path}")
        return allow()

    if event == "preToolUse" and payload.get("tool_name") in {"Write", "Delete", "Edit"}:
        tool_input = payload.get("tool_input") or {}
        path = tool_path(tool_input if isinstance(tool_input, dict) else {})
        if path and is_secret_path(path):
            return deny(f"writing or deleting a secret file is blocked: {path}")
        if path and is_guard_path(path):
            return deny(f"editing guard files is blocked: {path}")
        return allow()

    return allow()


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        json.dump(deny("guard hook received invalid input"), sys.stdout)
        return 0
    if not isinstance(payload, dict):
        json.dump(deny("guard hook received invalid input"), sys.stdout)
        return 0
    json.dump(evaluate(payload), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
