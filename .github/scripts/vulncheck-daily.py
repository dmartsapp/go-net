#!/usr/bin/env python3
"""The daily vulnerability check: every go-net module, on main and at its latest tag.

    python3 .github/scripts/vulncheck-daily.py

Run by .github/workflows/vulncheck-daily.yaml once a day. For each module (each
directory with a go.mod), govulncheck scans main's code and, for a module that has
been released, the code at its latest tag - what a program importing go-net gets
today. A vulnerability counts when govulncheck finds the module's code calling the
vulnerable function; one only imported, never called, is listed but needs nothing.

Then:
  * each vulnerability that is called gets an issue, assigned to the owner, unless
    an open issue already names it (one issue per vulnerability, not one a day);
  * a report goes to Slack (secret SLACK_WEBHOOK_URL; without it, the run says so)
    and to the run's summary page - including open issues whose vulnerability is
    no longer found, to be closed by hand;
  * the run fails if anything is called or a scan could not run, so it shows red.

Environment:
  GH_TOKEN, GH_REPO    for gh (issues)
  SLACK_WEBHOOK_URL    the Slack incoming webhook (optional)
  RUN_URL              a link to this run, for the report and the issues
  GOVULNCHECK          the govulncheck binary (default: govulncheck)
  ASSIGNEE             who the issues are assigned to (default: farhansabbir)
  DRY_RUN              set: report only - no issues read or opened (make vulncheck-daily)
  GITHUB_STEP_SUMMARY  the run's summary page (optional)
  REPORT_JSON          also write the report as JSON here (the workflow keeps it as the run's
                       artifact vulncheck-report, which thelb's daily check reads)

Standard library only.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GOVULNCHECK = os.environ.get("GOVULNCHECK", "govulncheck")
ASSIGNEE = os.environ.get("ASSIGNEE", "farhansabbir")
LABELS = ["bug", "dependencies"]
TITLE_RE = re.compile(r"\b(GO-\d{4}-\d+)\b")
SEMVER_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?$")


def run(cmd, cwd=None, env=None, check=True):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError("%s: exit %d: %s" % (" ".join(cmd), p.returncode, (p.stderr or p.stdout).strip()[-800:]))
    return p


def modules(root):
    """Every directory beside the root with a go.mod of its own (the root holds no package)."""
    return sorted(d for d in os.listdir(root)
                  if not d.startswith(".") and os.path.isfile(os.path.join(root, d, "go.mod")))


def latest_tag(root, module):
    """The tag `go get module@latest` picks: the highest release (module/vX.Y.Z), or the highest
    pre-release if there is no release; None if the module was never tagged."""
    best = None
    for tag in run(["git", "tag", "-l", module + "/v*"], cwd=root).stdout.split():
        m = SEMVER_RE.match(tag[len(module) + 1:])
        if not m:
            continue
        key = (m.group(4) is None, int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4) or "")
        if best is None or key > best[0]:
            best = (key, tag)
    return best[1] if best else None


def parse_stream(text):
    """govulncheck -format json writes a stream of JSON objects, one after another."""
    dec, i, out = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        out.append(obj)


def symbol(frame):
    name = frame.get("function", "")
    if frame.get("receiver"):
        name = frame["receiver"].lstrip("*") + "." + name
    return "%s.%s" % (frame.get("package", ""), name) if name else frame.get("package", "")


def scan(path):
    """govulncheck over one module directory: {"called": {id: info}, "imported": set, "osv": {id: osv}, "error": str|None}."""
    env = dict(os.environ, GOWORK="off")
    p = run([GOVULNCHECK, "-format", "json", "./..."], cwd=path, env=env, check=False)
    result = {"called": {}, "imported": set(), "osv": {}, "error": None}
    try:
        stream = parse_stream(p.stdout)
    except ValueError as e:
        stream = []
        result["error"] = "unreadable output (%s)" % e
    if p.returncode != 0:
        result["error"] = (p.stderr or p.stdout).strip()[-600:] or "exit %d" % p.returncode
        return result
    for obj in stream:
        if "osv" in obj and isinstance(obj["osv"], dict):
            result["osv"][obj["osv"]["id"]] = obj["osv"]
        f = obj.get("finding")
        if not f:
            continue
        trace = f.get("trace") or []
        vid = f.get("osv")
        if trace and trace[0].get("function"):
            info = result["called"].setdefault(vid, {"fixed": f.get("fixed_version", ""), "module": "", "symbols": set(), "from": set()})
            info["module"] = "%s@%s" % (trace[0].get("module", ""), trace[0].get("version", "") or "?")
            info["symbols"].add(symbol(trace[0]))
            if len(trace) > 1:
                info["from"].add(symbol(trace[-1]))
        elif vid:
            result["imported"].add(vid)
    result["imported"] -= set(result["called"])
    return result


def check_all(root):
    """Scan every module on main and at its latest tag. Returns (targets, vulns, imported, errors)."""
    targets, vulns, imported, errors = [], {}, {}, []
    work = tempfile.mkdtemp(prefix="vulncheck-")
    try:
        for mod in modules(root):
            places = [("%s (main)" % mod, os.path.join(root, mod))]
            tag = latest_tag(root, mod)
            if tag:
                wt = os.path.join(work, tag.replace("/", "_"))
                run(["git", "worktree", "add", "--detach", "--quiet", wt, tag], cwd=root)
                places.append((tag, os.path.join(wt, mod)))
            for label, path in places:
                targets.append(label)
                r = scan(path)
                if r["error"]:
                    errors.append((label, r["error"]))
                for vid, info in r["called"].items():
                    v = vulns.setdefault(vid, {"osv": r["osv"].get(vid, {}), "fixed": info["fixed"], "module": info["module"],
                                               "symbols": set(), "from": set(), "where": []})
                    v["symbols"] |= info["symbols"]
                    v["from"] |= info["from"]
                    v["where"].append(label)
                for vid in r["imported"]:
                    imported.setdefault(vid, []).append(label)
    finally:
        run(["git", "worktree", "prune"], cwd=root, check=False)
        shutil.rmtree(work, ignore_errors=True)
    return targets, vulns, imported, errors


# ---- issues

def open_issues():
    """Open issues whose title names a vulnerability: {id: number}."""
    p = run(["gh", "issue", "list", "--state", "open", "--limit", "200", "--json", "number,title"])
    found = {}
    for issue in json.loads(p.stdout or "[]"):
        for vid in TITLE_RE.findall(issue["title"]):
            found.setdefault(vid, issue["number"])
    return found


def summary_of(v):
    return (v["osv"].get("summary") or v["osv"].get("details", "").split("\n")[0] or "").strip()


def aliases_of(v):
    return [a for a in v["osv"].get("aliases", []) if a.startswith("CVE-")]


def issue_body(vid, v, run_url):
    lines = [
        "govulncheck's daily check found go-net's code calling a vulnerable function.",
        "",
        "- **Vulnerability**: [%s](https://pkg.go.dev/vuln/%s)%s" % (vid, vid, (" (" + ", ".join(aliases_of(v)) + ")") if aliases_of(v) else ""),
        "- **What**: %s" % (summary_of(v) or "see the advisory"),
        "- **In**: `%s`" % v["module"],
        "- **Fixed in**: %s" % ("`%s`" % v["fixed"] if v["fixed"] else "no fixed version yet"),
        "- **Found in**: %s" % ", ".join("`%s`" % w for w in v["where"]),
        "- **Vulnerable function**: %s" % ", ".join("`%s`" % s for s in sorted(v["symbols"])),
    ]
    if v["from"]:
        lines.append("- **Called from**: %s" % ", ".join("`%s`" % s for s in sorted(v["from"])))
    lines += ["", "Move the dependency (or the `go` line, for the standard library) to the fixed version, check, and tag the modules affected."]
    if run_url:
        lines += ["", "Run: %s" % run_url]
    return "\n".join(lines) + "\n"


def file_issues(vulns, run_url):
    """One issue per vulnerability not already open. Returns ({id: (number, new)}, [problems])."""
    existing, made, problems = open_issues(), {}, []
    for vid in sorted(vulns):
        if vid in existing:
            made[vid] = (existing[vid], False)
            continue
        v = vulns[vid]
        title = "Vulnerability %s in %s: %s" % (vid, v["module"].split("@")[0], summary_of(v) or "see the advisory")
        cmd = ["gh", "issue", "create", "--title", title[:250], "--body", issue_body(vid, v, run_url), "--assignee", ASSIGNEE]
        for label in LABELS:
            cmd += ["--label", label]
        try:
            url = run(cmd).stdout.strip().splitlines()[-1]
            made[vid] = (int(url.rstrip("/").rsplit("/", 1)[-1]), True)
        except (RuntimeError, ValueError, IndexError) as e:
            problems.append("issue for %s not opened: %s" % (vid, e))
    stale = sorted((n, vid) for vid, n in existing.items() if vid not in vulns)
    return made, stale, problems


# ---- the report

def slack_escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def report(targets, vulns, imported, errors, issues, stale, problems, repo, run_url, tool):
    """(Slack text, Markdown) for the same report."""
    server = "https://github.com/" + repo
    ok = not vulns and not errors
    parts = []
    if vulns:
        parts.append("%d vulnerabilit%s called" % (len(vulns), "y" if len(vulns) == 1 else "ies"))
    if errors:
        parts.append("%d scan error%s" % (len(errors), "" if len(errors) == 1 else "s"))
    head = "go-net daily vulnerability check: " + (", ".join(parts) or "clean")
    scope = "%d modules on main, %d release tags - %s" % (
        sum(1 for t in targets if t.endswith("(main)")), sum(1 for t in targets if not t.endswith("(main)")), tool)
    s = [("%s *%s*" % (":white_check_mark:" if ok else ":rotating_light:", slack_escape(head))), slack_escape(scope)]
    m = ["## " + head, "", scope, "", "Scanned: " + ", ".join("`%s`" % t for t in targets), ""]
    for vid in sorted(vulns):
        v = vulns[vid]
        num, new = issues.get(vid, (None, False))
        ref_s = (" - <%s/issues/%d|#%d>%s" % (server, num, num, " (new)" if new else "")) if num else ""
        ref_m = (" - #%d%s" % (num, " (new)" if new else "")) if num else ""
        fixed = ("fixed in %s" % v["fixed"]) if v["fixed"] else "no fix yet"
        where = ", ".join(v["where"])
        s.append(slack_escape("• ") + "<https://pkg.go.dev/vuln/%s|%s> %s in %s, %s - %s%s" % (
            vid, vid, slack_escape(summary_of(v)), slack_escape(v["module"]), slack_escape(fixed), slack_escape(where), ref_s))
        m.append("- [%s](https://pkg.go.dev/vuln/%s) %s in `%s`, %s - %s%s" % (vid, vid, summary_of(v), v["module"], fixed, where, ref_m))
    for label, err in errors:
        first = err.splitlines()[-1] if err else ""
        s.append(slack_escape("• scan error, %s: %s" % (label, first[:300])))
        m.append("- scan error, `%s`: %s" % (label, first[:300]))
    if imported:
        names = ", ".join(sorted(imported))
        s.append(slack_escape("Imported but never called (nothing to do): " + names))
        m += ["", "Imported but never called (nothing to do): " + names]
    if stale:
        s.append("Open issues no longer found - close them if fixed: " + ", ".join("<%s/issues/%d|#%d> %s" % (server, n, n, vid) for n, vid in stale))
        m += ["", "Open issues no longer found - close them if fixed: " + ", ".join("#%d %s" % (n, vid) for n, vid in stale)]
    for p in problems:
        s.append(slack_escape("• " + p))
        m.append("- " + p)
    if run_url:
        s.append("<%s|The run>" % run_url)
        m += ["", "[The run](%s)" % run_url]
    return "\n".join(s), "\n".join(m) + "\n"


def write_json(path, targets, vulns, imported, errors, issues, repo, run_url, tool, markdown):
    """The report for other repositories' checks: status is clean, findings or error."""
    data = {
        "schema": 1, "repo": repo, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "findings" if vulns else ("error" if errors else "clean"),
        "run_url": run_url, "tool": tool, "targets": targets,
        "vulns": [{"id": vid, "summary": summary_of(v), "aliases": aliases_of(v), "module": v["module"], "fixed": v["fixed"],
                   "where": v["where"], "issue": (issues.get(vid) or (None,))[0]} for vid, v in sorted(vulns.items())],
        "imported": sorted(imported),
        "errors": [{"target": t, "error": e} for t, e in errors],
        "markdown": markdown,
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def post_slack(webhook, text):
    req = urllib.request.Request(webhook, data=json.dumps({"text": text}).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()


def main():
    repo = os.environ.get("GH_REPO", "dmartsapp/go-net")
    run_url = os.environ.get("RUN_URL", "")
    tool = run([GOVULNCHECK, "-version"], check=False).stdout.replace("\n", " ").strip()
    tool = " ".join(re.findall(r"(Go: \S+|Scanner: \S+)", tool)) or "govulncheck"

    targets, vulns, imported, errors = check_all(ROOT)
    issues, stale, problems = {}, [], []
    if os.environ.get("DRY_RUN"):
        print("DRY_RUN: no issues read or opened.")
    else:
        try:
            issues, stale, problems = file_issues(vulns, run_url)
        except RuntimeError as e:
            problems.append("issues not checked: %s" % e)

    text, markdown = report(targets, vulns, imported, errors, issues, stale, problems, repo, run_url, tool)
    if os.environ.get("REPORT_JSON"):
        write_json(os.environ["REPORT_JSON"], targets, vulns, imported, errors, issues, repo, run_url, tool, markdown)
    print(markdown)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(markdown)

    webhook = os.environ.get("SLACK_WEBHOOK_URL", "")
    if webhook:
        try:
            post_slack(webhook, text)
            print("Posted the report to Slack.")
        except Exception as e:  # the report is on the summary page either way
            print("::warning title=Slack::the report was not posted: %s" % e)
            problems.append("slack")
    else:
        print("::notice title=Slack::no SLACK_WEBHOOK_URL secret, so the report was not posted")

    return 1 if vulns or errors or problems else 0


if __name__ == "__main__":
    sys.exit(main())
