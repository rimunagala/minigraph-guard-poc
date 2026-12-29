#!/usr/bin/env python3
"""Compare a repository and changed submodule snapshots without checking out code.

Only canonical public GitHub HTTPS repositories already recorded in the base
snapshot may be fetched automatically. New origins, changed origins, unsupported
URLs, missing objects and incomplete scans fail analysis, rather than pass.
Use --allow-repository OWNER/NAME only from reviewed, trusted policy.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile


SPEC = importlib.util.spec_from_file_location(
    "minigraph_guard", Path(__file__).with_name("check_minigraph_freeze.py")
)
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)
SHA = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
MAX_DEPTH = 8
MAX_COMPARISONS = 100


def repository_name(value):
    if not REPOSITORY.fullmatch(value) or any(
        part in {".", ".."} for part in value.split("/")
    ):
        raise guard.AnalysisError("Invalid approved GitHub repository: " + value)
    return value.lower()


def github_repository(url):
    prefix = "https://github.com/"
    if not url.startswith(prefix):
        raise guard.AnalysisError("Only canonical GitHub HTTPS origins are supported: " + url)
    name = url[len(prefix):]
    if name.endswith(".git"):
        name = name[:-4]
    return repository_name(name)


def submodule_paths(repo, tree):
    result = {}
    for entry in guard.git(repo, "ls-tree", "-r", "-z", tree).split(b"\0"):
        if entry:
            metadata, path = entry.split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split()
            if mode == "160000" and kind == "commit":
                result[path.decode("utf-8")] = object_id
    return result


def submodule_origins(repo, tree):
    blob = guard.read_blob(repo, tree, ".gitmodules")
    if blob is None:
        return {}
    if blob[1] != "100644":
        raise guard.AnalysisError(".gitmodules must be a regular non-executable file")
    entries = {}
    # --no-includes prevents configuration-controlled reads outside this blob.
    data = guard.git(
        repo, "config", "--no-includes", "--null", "--blob", tree + ":.gitmodules",
        "--list",
    )
    for entry in data.split(b"\0"):
        if not entry:
            continue
        key, _, value = entry.decode("utf-8").partition("\n")
        if not key.startswith("submodule.") or "." not in key[len("submodule."):]:
            continue
        name, field = key[len("submodule."):].rsplit(".", 1)
        if field in {"path", "url"}:
            section = entries.setdefault(name, {})
            if field in section:
                raise guard.AnalysisError("Duplicate submodule " + field)
            section[field] = value
    origins = {}
    for section in entries.values():
        if set(section) != {"path", "url"}:
            raise guard.AnalysisError("Submodule requires both path and URL")
        path = section["path"]
        if (not path or "\\" in path or any(ord(char) < 32 for char in path)
                or PurePosixPath(path).is_absolute()
                or any(part in {"", ".", ".."} for part in path.split("/"))):
            raise guard.AnalysisError("Invalid submodule path: " + path)
        if path in origins:
            raise guard.AnalysisError("Duplicate submodule path: " + path)
        origins[path] = section["url"]
    return origins


def fetch_git(repo, *args, data=None):
    environment = {key: value for key, value in os.environ.items()
                   if not key.upper().startswith("GIT_")}
    environment.update({
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
    })
    try:
        result = subprocess.run(
            ["git", "-c", "credential.helper=", "-c", "protocol.allow=never",
             "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false",
             "-c", "core.hooksPath=" + os.devnull, "-C", str(repo), *args],
            env=environment, input=data, capture_output=True, timeout=180, check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise guard.AnalysisError("Submodule Git operation timed out") from error
    if result.returncode:
        raise guard.AnalysisError(result.stderr.decode("utf-8", errors="replace").strip())
    return result.stdout


class RepositoryComparison:
    def __init__(self, cache, allowed=()):
        self.cache = Path(cache)
        self.allowed = {repository_name(name) for name in allowed}
        self.fetched = set()
        self.comparisons = 0

    def fetch(self, name, revision):
        if not SHA.fullmatch(revision):
            raise guard.AnalysisError("Invalid submodule commit: " + revision)
        repo = self.cache / hashlib.sha256(name.encode()).hexdigest()
        if not repo.exists():
            repo.mkdir()
            fetch_git(repo, "init", "--quiet", "--template=")
        if (name, revision) not in self.fetched:
            fetch_git(
                repo, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules",
                "--depth=1", "https://github.com/" + name + ".git", revision,
            )
            actual = fetch_git(
                repo, "rev-parse", "--verify", revision + "^{commit}"
            ).decode().strip()
            if actual != revision:
                raise guard.AnalysisError("Submodule commit did not match requested SHA")
            self.fetched.add((name, revision))
        return repo

    def compare(self, repo, base, head, prefix="", depth=0):
        self.comparisons += 1
        if depth > MAX_DEPTH or self.comparisons > MAX_COMPARISONS:
            raise guard.AnalysisError("Submodule comparison limit exceeded")
        base = guard.git(
            repo, "rev-parse", "--verify", "--end-of-options", base + "^{tree}"
        ).decode().strip()
        head = guard.git(
            repo, "rev-parse", "--verify", "--end-of-options", head + "^{tree}"
        ).decode().strip()
        violations = [(prefix + path, reason)
                      for path, reason in guard.check_changes(repo, base, head)]
        before, after = submodule_paths(repo, base), submodule_paths(repo, head)
        old_origins = submodule_origins(repo, base)
        new_origins = submodule_origins(repo, head)
        allowed = set(self.allowed)
        for url in old_origins.values():
            try:
                allowed.add(github_repository(url))
            except guard.AnalysisError:
                # An unchanged unsupported origin need not be fetched.
                pass
        for path in sorted(before.keys() | after.keys()):
            old, new = before.get(path), after.get(path)
            old_url, new_url = old_origins.get(path), new_origins.get(path)
            if old == new and old_url == new_url:
                continue
            display = prefix + path
            if new is None:
                print("Removed submodule: " + display)
                continue
            if new_url is None or (old is not None and old_url is None):
                raise guard.AnalysisError("Missing submodule origin: " + display)
            name = github_repository(new_url)
            if old is not None and github_repository(old_url) != name:
                raise guard.AnalysisError("Submodule origin changed; review required: " + display)
            if name not in allowed:
                raise guard.AnalysisError(
                    "Unapproved new submodule origin {} at {}".format(name, display)
                )
            if old == new:
                continue
            print("Comparing {} [{}]: {} -> {}".format(
                display, name, old or "<empty>", new
            ))
            child = self.fetch(name, new)
            if old:
                self.fetch(name, old)
                child_base = old
            else:
                child_base = fetch_git(
                    child, "hash-object", "-w", "-t", "tree", "--stdin", data=b""
                ).decode().strip()
            violations.extend(self.compare(
                child, child_base, new, display + "/", depth + 1
            ))
        return violations


def event_comparison(repo, event_name, event):
    actual = guard.git(repo, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    if event_name == "pull_request":
        request = event["pull_request"]
        if request["base"]["ref"] != "master":
            raise guard.AnalysisError("The pilot only targets master")
        expected = request["head"]["sha"]
        parents = guard.git(repo, "show", "-s", "--format=%P", actual).decode().split()
        if len(parents) != 2 or parents[1] != expected:
            raise guard.AnalysisError("Expected the two-parent PR merge with matching head")
        return parents[0], actual
    if event_name == "merge_group":
        group = event["merge_group"]
        base, head = group["base_sha"], group["head_sha"]
        if group["base_ref"] != "refs/heads/master":
            raise guard.AnalysisError("The pilot only targets master")
        if not SHA.fullmatch(base) or not SHA.fullmatch(head) or actual != head:
            raise guard.AnalysisError("Merge-group checkout does not match event snapshots")
        guard.git(repo, "cat-file", "-e", base + "^{commit}")
        return base, head
    raise guard.AnalysisError("Unsupported CI event: " + event_name)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument("--event-path", type=Path)
    parser.add_argument("--event-name")
    parser.add_argument("--allow-repository", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        if args.event_path:
            if args.base or args.head or not args.event_name:
                raise guard.AnalysisError("Choose either explicit snapshots or a CI event")
            base, head = event_comparison(
                args.repository, args.event_name,
                json.loads(args.event_path.read_text(encoding="utf-8")),
            )
        elif args.base and args.head and not args.event_name:
            base, head = args.base, args.head
        else:
            raise guard.AnalysisError("Supply both snapshots or a supported CI event")
        with tempfile.TemporaryDirectory(prefix="minigraph-objects-") as cache:
            violations = RepositoryComparison(cache, args.allow_repository).compare(
                args.repository, base, head
            )
        for path, reason in violations:
            guard.annotation(reason, path)
        if violations:
            print("Minigraph retirement policy violated. Remove new legacy dependencies "
                  "or request a reviewed compatibility/retirement exception.")
            print("Guide: " + os.environ.get("MINIGRAPH_GUIDE_URL", guard.GUIDE_URL))
            return 1
        print("No frozen parser edits or new recognized references detected "
              "in compared repository/submodule snapshots.")
        return 0
    except (guard.AnalysisError, OSError, UnicodeError, ValueError, KeyError,
            TypeError, RecursionError) as error:
        guard.annotation("Repository comparison could not be completed: " + str(error))
        print("This is an analysis failure, not a successful freeze check.")
        return 2


if __name__ == "__main__":
    sys.exit(main())
