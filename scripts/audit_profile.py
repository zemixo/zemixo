#!/usr/bin/env python3
"""Fail when a profile recommendation is broken, misleading, or unsafe."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.parse
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = "zemixo-profile-audit/1.0"
GITHUB_REPOS = (
    "apple-presubmit-audit",
    "claude-agent-ledger",
)
GITHUB_API = "https://api.github.com/repos/zemixo/"
SURFACES = (
    ("https://tinyweblab.com", "未完待续"),
)
PUBLIC_ALIAS = "Zemixo"
PUBLIC_EMAIL = "zemixo.git@gmail.com"
CONTACT = "https://github.com/zemixo/zemixo/issues"
WITHHELD_SURFACES = (
    "https://github.com/zemixo/iOS-apps-portfolio",
)


class Audit:
    def __init__(self) -> None:
        self.failures: list[str] = []

    def fail(self, message: str) -> None:
        self.failures.append(message)
        print(f"FAIL: {message}", file=sys.stderr)

    def pass_(self, message: str) -> None:
        print(f"PASS: {message}")


class RequestError(RuntimeError):
    """Request diagnostics safe to include in the public audit log."""


def request_bytes(url: str, *, github_token: str = "") -> bytes:
    headers = None
    options = ["--location"]
    if github_token:
        if url not in {GITHUB_API + name for name in GITHUB_REPOS}:
            raise RequestError("unexpected GitHub API destination")
        # Keep credentials out of process arguments and never follow redirects.
        options = ["--header", "@-"]
        headers = f"Authorization: Bearer {github_token}\n".encode()

    try:
        result = subprocess.run(
            [
                "curl",
                "--disable",
                "--silent",
                "--fail",
                "--write-out",
                "%{stderr}%{http_code}",
                *options,
                "--retry",
                "3",
                "--retry-all-errors",
                "--connect-timeout",
                "10",
                "--max-time",
                "30",
                "--user-agent",
                USER_AGENT,
                url,
            ],
            input=headers,
            capture_output=True,
            check=False,
            timeout=130,
        )
    except (subprocess.TimeoutExpired, OSError) as error:
        raise RequestError(type(error).__name__) from error

    # Never include arbitrary response bodies, URLs, or curl diagnostics.
    status = result.stderr.strip()
    if result.returncode or not re.fullmatch(rb"2[0-9]{2}", status):
        code = status.decode() if re.fullmatch(rb"[0-9]{3}", status) else "unknown"
        raise RequestError(f"HTTP {code}, curl exit {result.returncode}")
    return result.stdout


def request_text(url: str) -> str:
    return request_bytes(url).decode("utf-8", errors="replace")


def request_json(url: str, *, github_token: str = "") -> object:
    return json.loads(request_bytes(url, github_token=github_token))


def normalized_url(url: str) -> str:
    """Canonicalize host casing and root slashes without hiding URL changes."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path.rstrip("/")
    if parts.netloc.lower() == "github.com":
        path = urllib.parse.unquote(path).lower()
    return urllib.parse.urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), path, parts.query, parts.fragment)
    )


def profile_links(profile: str) -> set[str]:
    markdown = re.findall(r"\]\(\s*<?([^\s)>]+)", profile)
    plain = re.findall(r"(?:https?://|mailto:)[^\s<>\"')\]]+", profile, re.I)
    return set(markdown + plain)


def audit_profile_links(audit: Audit) -> None:
    profile = (ROOT / "README.md").read_text(encoding="utf-8")
    approved = {
        normalized_url(url)
        for url in (
            CONTACT,
            f"mailto:{PUBLIC_EMAIL}",
            *(url for url, _ in SURFACES),
            *(f"https://github.com/zemixo/{name}" for name in GITHUB_REPOS),
        )
    }
    withheld = {normalized_url(url) for url in WITHHELD_SURFACES}
    initial_failures = len(audit.failures)
    for url in sorted(profile_links(profile)):
        try:
            normalized = normalized_url(url)
        except ValueError:
            audit.fail("README contains a malformed recommendation URL")
            continue
        if normalized in withheld:
            audit.fail("README reintroduced a surface that has not passed content review")
        elif normalized not in approved:
            # Do not print arbitrary URL values, which may contain credentials.
            audit.fail("README contains a link outside the reviewed recommendations")
    if len(audit.failures) == initial_failures:
        audit.pass_("all README links are reviewed recommendations or the contact address")


def audit_profile_identity(audit: Audit) -> None:
    profile = (ROOT / "README.md").read_text(encoding="utf-8")
    lines = profile.splitlines()
    if (
        not lines
        or lines[0] != f"# {PUBLIC_ALIAS}"
        or "Independent developer." not in lines
    ):
        audit.fail("README must use the public alias and location-free introduction")
    elif any(
        address != PUBLIC_EMAIL
        for address in re.findall(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", profile)
    ):
        audit.fail("README must not expose an unapproved email address")
    else:
        audit.pass_("README uses the public alias and only the approved public contact")


class PageTitle(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.fragments: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.fragments.append(data)


def audit_surfaces(audit: Audit) -> None:
    for url, marker in SURFACES:
        try:
            body = request_text(url)
        except (RuntimeError, ValueError) as error:
            audit.fail(f"{url} could not be verified ({type(error).__name__})")
            continue
        title = PageTitle()
        title.feed(body)
        if marker not in "".join(title.fragments):
            audit.fail(f"{url} is reachable but its reviewed page title is missing")
            continue
        audit.pass_(f"{url} is reachable and identifies the intended surface")


def audit_github_repositories(audit: Audit, github_token: str = "") -> None:
    for name in GITHUB_REPOS:
        try:
            repo = request_json(GITHUB_API + name, github_token=github_token)
        except RequestError as error:
            audit.fail(f"{name}: GitHub metadata request failed ({error})")
            continue
        except ValueError:
            audit.fail(f"{name}: invalid GitHub metadata")
            continue

        if not isinstance(repo, dict) or repo.get("full_name") != f"zemixo/{name}":
            audit.fail(f"{name}: unexpected GitHub repository identity")
            continue

        problems = []
        if repo.get("private") is not False:
            problems.append("not public")
        if repo.get("fork") is not False:
            problems.append("is a fork")
        if repo.get("archived") is not False:
            problems.append("is archived")
        if not repo.get("description"):
            problems.append("has no description")
        if repo.get("default_branch") != "main":
            problems.append("does not use main as its default branch")

        if problems:
            audit.fail(f"{name}: " + "; ".join(problems))
        else:
            audit.pass_(f"{name} is public, original, active, and described")


def audit_package(audit: Audit) -> None:
    try:
        package = request_json(
            "https://registry.npmjs.org/claude-agent-ledger/latest"
        )
    except (RuntimeError, ValueError) as error:
        audit.fail(f"npm package could not be verified ({type(error).__name__})")
        return

    if (
        not isinstance(package, dict)
        or package.get("name") != "claude-agent-ledger"
        or not package.get("version")
    ):
        audit.fail("npm returned unexpected claude-agent-ledger metadata")
        return

    version = package["version"]
    if not isinstance(version, str) or not re.fullmatch(
        r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", version
    ):
        audit.fail("npm returned an invalid release version")
        return
    try:
        source = request_json(
            "https://raw.githubusercontent.com/"
            f"zemixo/claude-agent-ledger/v{version}/package.json"
        )
    except (RuntimeError, ValueError) as error:
        audit.fail(f"published release metadata could not be verified ({type(error).__name__})")
        return
    if (
        not isinstance(source, dict)
        or source.get("name") != "claude-agent-ledger"
        or source.get("version") != version
    ):
        audit.fail("claude-agent-ledger npm metadata does not match its release tag")
    elif not isinstance(package.get("dist"), dict) or not package["dist"].get("tarball"):
        audit.fail("claude-agent-ledger npm metadata has no package archive")
    else:
        audit.pass_(
            f"claude-agent-ledger npm metadata matches release tag v{version} "
            "(installation not tested)"
        )


def tracked_paths() -> list[str]:
    output = subprocess.check_output(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
    )
    return [
        item.decode("utf-8", errors="replace")
        for item in output.split(b"\0")
        if item
    ]


def unsafe_path(path: str) -> bool:
    lowered = path.lower()
    name = Path(lowered).name
    if lowered.startswith(".wrangler/") or "/.wrangler/" in lowered:
        return True
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return True
    if name in {"id_rsa", "id_ed25519", "credentials", "secrets"}:
        return True
    return Path(lowered).suffix in {".pem", ".key", ".p12", ".pfx"}


def audit_sensitive_material(audit: Audit) -> None:
    bad_paths = sorted(path for path in tracked_paths() if unsafe_path(path))
    if bad_paths:
        for path in bad_paths:
            audit.fail(f"tracked sensitive/generated path: {path}")
    else:
        audit.pass_("no sensitive or local deployment paths are tracked")

    token_patterns = (
        "-----BEGIN [A-Z ]*PRIVATE KEY-----",
        "github" + "_pat_[A-Za-z0-9_]{20,}",
        "gh" + "[pousr]_[A-Za-z0-9]{30,}",
        "AK" + "IA[0-9A-Z]{16}",
        "sk" + "-[A-Za-z0-9_-]{20,}",
        "CLOUDFLARE_" + "API_TOKEN[[:space:]]*[:=]"
        "[[:space:]]*['\"]?[A-Za-z0-9_-]{20,}",
    )
    revisions = subprocess.check_output(
        ["git", "rev-list", "--all"],
        cwd=ROOT,
        text=True,
    ).split()
    if not revisions:
        audit.pass_("repository history is empty")
        return

    scan = subprocess.run(
        [
            "git",
            "grep",
            "-I",
            "-l",
            "-E",
            "-e",
            "|".join(token_patterns),
            *revisions,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if scan.returncode not in (0, 1):
        audit.fail("repository history scan could not complete")
        return

    matched_paths = sorted(
        {
            line.split(":", 1)[1]
            for line in scan.stdout.splitlines()
            if ":" in line
        }
    )
    if matched_paths:
        for path in matched_paths:
            audit.fail(f"possible credential pattern in repository history: {path}")
    else:
        audit.pass_("repository history contains no recognized credential patterns")


def main() -> int:
    github_token = os.environ.pop("PROFILE_AUDIT_TOKEN", "")
    audit = Audit()
    audit_sensitive_material(audit)
    audit_profile_links(audit)
    audit_profile_identity(audit)
    audit_surfaces(audit)
    audit_github_repositories(audit, github_token)
    audit_package(audit)

    if audit.failures:
        print(
            f"\nProfile audit failed with {len(audit.failures)} problem(s).",
            file=sys.stderr,
        )
        return 1
    print("\nProfile audit passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
