#!/usr/bin/env python3
"""The API check: each released go-net module's API here, against its latest tag.

    python3 .github/scripts/api-check.py

For each module (each directory with a go.mod) that has been tagged, apidiff
compares the exported API at the module's latest tag with the API in this
checkout, built for Linux, macOS and Windows in turn: a file built for one
system only is part of the API on that system only. It prints what changed and
the smallest next version that fits:

  * nothing exported changed: a patch, vX.Y.(Z+1);
  * only additions: a minor version, vX.(Y+1).0;
  * something removed, or changed so that a program using it may no longer
    build: at v1 or later that needs a new major version - a new module path,
    .../v2 - so the check FAILS; at v0 it is allowed, and the next tag must be
    a minor version, v0.(Y+1).0.

A module never tagged has nothing to compare with, and one whose directory is
the same as at its tag has nothing to release; both are listed as such.

Environment:
  APIDIFF              the apidiff binary (default: apidiff; ci.yaml pins the version CI uses)
  GITHUB_STEP_SUMMARY  the run's summary page (optional)

Exit status: 0 when no module at v1 or later breaks its API, 1 when one does,
2 when an API could not be read.

Standard library only.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
APIDIFF = os.environ.get("APIDIFF", "apidiff")
SYSTEMS = ("linux", "darwin", "windows")
SEMVER_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$")


class Unreadable(Exception):
    """An API that apidiff could not read."""


def run(cmd, cwd=None, env=None):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if p.returncode != 0:
        raise Unreadable("%s: exit %d: %s" % (" ".join(cmd), p.returncode, (p.stderr or p.stdout).strip()[-800:]))
    return p.stdout


def modules(root):
    """Every directory beside the root with a go.mod of its own (the root holds no package)."""
    return sorted(d for d in os.listdir(root)
                  if not d.startswith(".") and os.path.isfile(os.path.join(root, d, "go.mod")))


def module_path(moddir):
    with open(os.path.join(moddir, "go.mod")) as f:
        for line in f:
            if line.startswith("module "):
                return line.split()[1]
    raise Unreadable("%s/go.mod has no module line" % moddir)


def latest_tag(root, module):
    """The tag `go get module@latest` picks: the highest release (module/vX.Y.Z), or the highest
    pre-release if there is no release; None if the module was never tagged."""
    best = None
    for tag in run(["git", "tag", "-l", module + "/v*"], cwd=root).split():
        m = SEMVER_RE.match(tag[len(module) + 1:])
        if not m:
            continue
        key = (m.group(4) is None, int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4) or "")
        if best is None or key > best[0]:
            best = (key, tag)
    return best[1] if best else None


def export(moddir, path, goos, out):
    """Write the module's API, as built for goos, to out."""
    env = dict(os.environ, GOOS=goos, GOWORK="off", CGO_ENABLED="0")
    run([APIDIFF, "-m", "-w", out, path], cwd=moddir, env=env)


def changes(old, new):
    """apidiff's verdict on two exports: (incompatible, compatible), each a list of lines."""
    found = {"Incompatible changes:": [], "Compatible changes:": []}
    section = None
    for line in run([APIDIFF, "-m", old, new]).splitlines():
        if line in found:
            section = found[line]
        elif line.startswith("- ") and section is not None:
            section.append(line[2:])
    return found["Incompatible changes:"], found["Compatible changes:"]


def merge(per_system):
    """One list from each system's: a change seen on only some systems names them."""
    order, seen = [], {}
    for goos in SYSTEMS:
        for change in per_system.get(goos, []):
            if change not in seen:
                seen[change] = []
                order.append(change)
            seen[change].append(goos)
    return [c if len(seen[c]) == len(SYSTEMS) else "%s (%s)" % (c, ", ".join(seen[c])) for c in order]


def next_version(tag_version, breaking, added):
    major, minor, patch = (int(x) for x in SEMVER_RE.match(tag_version).group(1, 2, 3))
    if breaking and major >= 1:
        return "v%d.0.0, as a new module path (/v%d)" % (major + 1, major + 1)
    if breaking or added:
        return "v%d.%d.0" % (major, minor + 1)
    return "v%d.%d.%d" % (major, minor, patch + 1)


def check(root, module, work):
    """Compare one module with its latest tag. Returns a result dict."""
    tag = latest_tag(root, module)
    if tag is None:
        return {"module": module, "tag": None}
    version = tag[len(module) + 1:]
    if subprocess.run(["git", "diff", "--quiet", tag, "--", module], cwd=root).returncode == 0:
        return {"module": module, "tag": tag, "version": version, "unchanged": True}
    here = os.path.join(root, module)
    path = module_path(here)
    tree = os.path.join(work, tag.replace("/", "_"))
    run(["git", "worktree", "add", "--detach", "--quiet", tree, tag], cwd=root)
    try:
        old_path = module_path(os.path.join(tree, module))
        if old_path != path:  # a new major version's path: nothing of the old one to keep
            return {"module": module, "tag": tag, "version": version, "path_changed": (old_path, path)}
        breaking, added = {}, {}
        for goos in SYSTEMS:
            old = os.path.join(work, "%s-%s-old" % (module, goos))
            new = os.path.join(work, "%s-%s-new" % (module, goos))
            export(os.path.join(tree, module), path, goos, old)
            export(here, path, goos, new)
            breaking[goos], added[goos] = changes(old, new)
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", tree], cwd=root, capture_output=True)
    breaking, added = merge(breaking), merge(added)
    return {"module": module, "tag": tag, "version": version, "breaking": breaking, "added": added,
            "next": next_version(version, breaking, added),
            "fails": bool(breaking) and int(SEMVER_RE.match(version).group(1)) >= 1}


def report(results, errors):
    """The report as Markdown lines."""
    lines = ["| Module | Latest tag | Since then | Next version |", "|---|---|---|---|"]
    details = []
    for r in results:
        if r["tag"] is None:
            lines.append("| %s | - | never tagged | - |" % r["module"])
            continue
        if r.get("unchanged"):
            lines.append("| %s | %s | no change since the tag | - |" % (r["module"], r["version"]))
            continue
        if "path_changed" in r:
            lines.append("| %s | %s | module path %s -> %s | a new major version |" % ((r["module"], r["version"]) + r["path_changed"]))
            continue
        b, a = len(r["breaking"]), len(r["added"])
        if b:
            what = "**%d breaking%s**" % (b, ", NOT ALLOWED at v1 and later" if r["fails"] else "")
            if a:
                what += ", %d added" % a
        elif a:
            what = "%d added" % a
        else:
            what = "no change to the API"
        lines.append("| %s | %s | %s | %s |" % (r["module"], r["version"], what, r["next"]))
        if b or a:
            details.append("")
            details.append("**%s** since %s:" % (r["module"], r["tag"]))
            details.extend("- breaking: `%s`" % c for c in r["breaking"])
            details.extend("- added: `%s`" % c for c in r["added"])
    for module, err in errors:
        lines.append("| %s | ? | **could not be read**: %s | - |" % (module, err.replace("\n", " ")[:300]))
    return lines + details


def main():
    if shutil.which(APIDIFF) is None and not os.path.isfile(APIDIFF):
        print("api-check: %s not found - go install golang.org/x/exp/cmd/apidiff@<the version in ci.yaml>" % APIDIFF, file=sys.stderr)
        return 2
    results, errors = [], []
    with tempfile.TemporaryDirectory(prefix="api-check-") as work:
        for module in modules(ROOT):
            try:
                results.append(check(ROOT, module, work))
            except Unreadable as e:
                errors.append((module, str(e)))
    subprocess.run(["git", "worktree", "prune"], cwd=ROOT, capture_output=True)
    lines = ["## API since each module's latest tag", ""] + report(results, errors)
    print("\n".join(lines))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("\n".join(lines) + "\n")
    if errors:
        return 2
    failed = [r["module"] for r in results if r.get("fails")]
    if failed:
        print("\napi-check: %s changed an API released at v1 or later in a way that breaks programs using it. "
              "Keep the old API (add beside it, deprecate), or release a new major version under a new module path."
              % ", ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
