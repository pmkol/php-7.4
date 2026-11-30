#!/usr/bin/env python3
"""Generate CVE release notes from the commits actually included in a tag.

Put CVE identifiers in commit subjects or CVE: trailers. Descriptions come
from Release-note: trailers, descriptive subjects, or referenced Upstream:
commits. Missing upstream metadata never prevents a CVE from being listed.
"""
import argparse
import datetime
import json
import os
import sys
import urllib.error
import urllib.request
from functools import lru_cache
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASELINE = "712e60f9edfd03f0960fc4fc3c2c375f42b90aa2"
TAG = re.compile(r"php-7\.4-(\d{8})(?:-([1-9]\d*))?\Z")
CVE = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)
GHSA = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.IGNORECASE)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def tag_key(name):
    match = TAG.fullmatch(name)
    if not match:
        raise ValueError("Release name must be php-7.4-YYYYMMDD[-N]")
    date = datetime.datetime.strptime(match[1], "%Y%m%d").date()
    return date, int(match[2] or 0)


def ancestor(base, target):
    result = subprocess.run(
        ["git", "merge-base", "--is-ancestor", base, target], cwd=ROOT
    )
    if result.returncode not in (0, 1):
        raise ValueError("Cannot inspect ancestry; fetch complete history and tags")
    return result.returncode == 0


@lru_cache(maxsize=None)
def github_metadata(path):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "php74-release-notes"}
    token = os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request("https://api.github.com/" + path, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except (urllib.error.URLError, TimeoutError, ValueError) as error:
        print(f"Warning: upstream metadata unavailable ({path}): {error}", file=sys.stderr)
        return {}


def description(subject, body):
    explicit = re.search(r"^Release-note:\s*(.+)$", body, re.MULTILINE | re.IGNORECASE)
    if explicit:
        return explicit[1].strip()
    summary = re.sub(r"^\[PHP 7\.4\]\s*", "", subject, flags=re.IGNORECASE)
    summary = CVE.sub("", summary)
    summary = re.sub(r"^(?:Backport|Fix(?:es)?)(?:\s+for)?\b", "", summary, flags=re.IGNORECASE)
    summary = summary.strip(" :;-–—.")
    # Old backports have only a CVE, sometimes followed by a parenthetical note.
    if summary and not summary.startswith("(") and summary.lower() != "ini examples":
        return summary
    upstream = re.search(r"^Upstream:\s*([0-9a-f]{7,40})\b", body, re.MULTILINE | re.IGNORECASE)
    if upstream:
        commit = upstream[1]
        result = subprocess.run(
            ["git", "show", "-s", "--format=%s", commit], cwd=ROOT,
            text=True, capture_output=True,
        )
        title = result.stdout.strip() if result.returncode == 0 else ""
        if not title:
            metadata = github_metadata(f"repos/php/php-src/commits/{commit}")
            message = metadata.get("commit", {}).get("message", "")
            title = message.splitlines()[0] if message else ""
        if title:
            advisory = GHSA.search(title)
            if advisory and re.fullmatch(r"(?:Fix\s+)?" + re.escape(advisory[0]), title, re.IGNORECASE):
                details = github_metadata(f"repos/php/php-src/security-advisories/{advisory[0]}")
                return details.get("summary") or title
            return title
    return "Security fix"


def patches(base, target):
    grouped = {}
    history = git("log", "--no-merges", "--reverse", "--topo-order", "--format=%H", f"{base}..{target}")
    for commit in history.splitlines():
        message = git("show", "-s", "--format=%B", commit)
        subject, _, body = message.partition("\n")
        trailers = re.findall(r"^CVE:\s*(.+)$", body, re.MULTILINE | re.IGNORECASE)
        identifiers = dict.fromkeys(cve.upper() for cve in CVE.findall("\n".join([subject, *trailers])))
        for cve in identifiers:
            if cve not in grouped:
                grouped[cve] = {"description": description(subject, body), "commits": []}
            grouped[cve]["commits"].append(commit)
    return grouped



def compatible_release(previous, target):
    if ancestor(previous, target):
        return True
    # Keep published tags immutable when release tooling commits are squashed.
    # A divergent tag is usable only if its source changes are still ancestors
    # of the target; the divergent part must contain release tooling only.
    common = git("merge-base", previous, target)
    changed = set(git("diff", "--name-only", common, previous).splitlines())
    tooling = {
        ".github/workflows/release.yml",
        "scripts/dev/package-release",
        "scripts/dev/release-notes.py",
        "scripts/dev/security-backports.json",
    }
    return changed <= tooling


def generate(release, repository, published):
    current_key = tag_key(release)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Expected an owner/repository name")
    target = git("rev-parse", "--verify", f"refs/tags/{release}^{{commit}}")
    if not ancestor(BASELINE, target):
        raise ValueError("Release does not include the audited PHP 7.4 baseline")

    previous, base = None, BASELINE
    candidates = []
    for name in set(published):
        if TAG.fullmatch(name) and tag_key(name) < current_key:
            candidates.append(name)
    for name in sorted(candidates, key=tag_key, reverse=True):
        commit = git("rev-parse", "--verify", f"refs/tags/{name}^{{commit}}")
        if ancestor(BASELINE, commit) and compatible_release(commit, target):
            previous, base = name, commit
            break

    current = patches(base, target)

    url = f"https://github.com/{repository}"
    count = len({commit for patch in current.values() for commit in patch["commits"]})
    lines = [f"PHP 7.4 security-patched source distribution from [{target[:11]}]({url}/commit/{target}).", "", "## Security fixes", ""]
    if previous:
        lines.append(f"New or additional fixes for **{len(current)} CVEs** across **{count} patch and supporting commits** since [{previous}]({url}/releases/tag/{previous}).")
    else:
        lines.append(f"Backported fixes and hardening for **{len(current)} CVEs** across **{count} patch and supporting commits** since baseline [{BASELINE[:11]}]({url}/commit/{BASELINE}).")
    lines.append("")
    if not current:
        lines.append("No new security patches in this release.")
    for cve, patch in current.items():
        links = ", ".join(f"[{commit[:11]}]({url}/commit/{commit})" for commit in patch["commits"])
        summary = patch["description"].rstrip(".")
        lines.append(f"- **{cve}** — {summary}. {links}")
    lines.extend([
        "",
        "This list reflects patches included in this release; it does not imply that all vulnerabilities discovered after PHP 7.4 reached end of life have been fixed.",
    ])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--released-tags-file", type=Path, required=True)
    args = parser.parse_args()
    print(generate(args.release, args.repository, args.released_tags_file.read_text().splitlines()), end="")
