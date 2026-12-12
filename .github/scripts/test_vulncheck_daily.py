#!/usr/bin/env python3
"""Tests for vulncheck-daily.py:  python3 .github/scripts/test_vulncheck_daily.py

A throw-away git repository with three modules stands in for go-net: "clean" (tagged),
"vuln" (tagged; calls a vulnerable function on main, and at its tag), "never" (untagged,
only imports one). A fake govulncheck answers per directory with govulncheck's JSON
stream, a fake gh records the issues it is asked to open, and a local HTTP server
stands in for Slack.
"""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "vulncheck-daily.py")

OSV = {"osv": {"id": "GO-2099-0001", "summary": "Crash in Parse", "aliases": ["CVE-2099-1234"]}}
CALLED = {"finding": {"osv": "GO-2099-0001", "fixed_version": "v0.99.0", "trace": [
    {"module": "golang.org/x/net", "version": "v0.64.0", "package": "golang.org/x/net/html", "function": "Parse"},
    {"module": "example.com/vuln", "package": "example.com/vuln", "function": "Run"}]}}
OSV2 = {"osv": {"id": "GO-2099-0002", "summary": "Only imported"}}
IMPORTED = {"finding": {"osv": "GO-2099-0002", "trace": [{"module": "golang.org/x/text", "version": "v0.1.0", "package": "golang.org/x/text/x"}]}}

FAKE_GOVULNCHECK = r'''#!/usr/bin/env python3
import json, os, sys
if sys.argv[1:] == ["-version"]:
    print("Go: go1.27.5\nScanner: govulncheck@v1.11.0\nDB: https://vuln.go.dev"); sys.exit(0)
name = os.path.basename(os.getcwd())
fixtures = json.load(open(os.environ["FIXTURES"]))
if name == "broken" and os.environ.get("BREAK"):
    sys.stderr.write("go: loading packages: boom\n"); sys.exit(1)
for obj in fixtures.get(name, []):
    print(json.dumps(obj, indent=2))
'''

FAKE_GH = r'''#!/usr/bin/env python3
import json, os, sys
log = os.environ["GH_LOG"]
args = sys.argv[1:]
with open(log, "a") as f: f.write(json.dumps(args) + "\n")
if args[:2] == ["issue", "list"]:
    print(os.environ.get("OPEN_ISSUES", "[]"))
elif args[:2] == ["issue", "create"]:
    print("https://github.com/dmartsapp/go-net/issues/42")
'''


class Slack(http.server.BaseHTTPRequestHandler):
    posts = []

    def do_POST(self):
        Slack.posts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def sh(cmd, cwd):
    subprocess.run(cmd, cwd=cwd, check=True, capture_output=True)


class VulncheckDaily(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.bin = os.path.join(cls.tmp, "bin")
        os.makedirs(cls.bin)
        for name, body in (("govulncheck", FAKE_GOVULNCHECK), ("gh", FAKE_GH)):
            p = os.path.join(cls.bin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)
        cls.fixtures = os.path.join(cls.tmp, "fixtures.json")
        with open(cls.fixtures, "w") as f:
            json.dump({"vuln": [OSV, CALLED], "never": [OSV2, IMPORTED], "clean": []}, f)
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), Slack)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def repo(self, extra=()):
        """A go-net stand-in: the script copied in, three modules (and any extra), two of them tagged."""
        r = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(r, ".github", "scripts"))
        with open(SCRIPT) as src, open(os.path.join(r, ".github", "scripts", "vulncheck-daily.py"), "w") as dst:
            dst.write(src.read())
        for mod in ("clean", "vuln", "never") + tuple(extra):
            os.makedirs(os.path.join(r, mod))
            with open(os.path.join(r, mod, "go.mod"), "w") as f:
                f.write("module example.com/%s\n\ngo 1.27.5\n" % mod)
        sh(["git", "init", "-q"], r)
        sh(["git", "add", "-A"], r)
        sh(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "init"], r)
        for tag in ("clean/v0.1.0", "clean/v0.3.0", "clean/v0.10.0-rc.1", "vuln/v0.2.0", "vuln/v0.2.1"):
            sh(["git", "tag", tag], r)
        return r

    def run_script(self, repo, **env):
        Slack.posts.clear()
        log = os.path.join(self.tmp, "gh.log")
        open(log, "w").close()
        summary = os.path.join(self.tmp, "summary.md")
        open(summary, "w").close()
        e = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], FIXTURES=self.fixtures, GH_LOG=log,
                 GITHUB_STEP_SUMMARY=summary, GH_REPO="dmartsapp/go-net", RUN_URL="https://example.invalid/run/1",
                 SLACK_WEBHOOK_URL="http://127.0.0.1:%d/hook" % self.server.server_port)
        e.update(env)
        p = subprocess.run([sys.executable, "-B", os.path.join(repo, ".github", "scripts", "vulncheck-daily.py")],
                           env=e, capture_output=True, text=True)
        with open(log) as f:
            calls = [json.loads(line) for line in f if line.strip()]
        with open(summary) as f:
            return p, calls, f.read()

    def test_finding_opens_an_issue_posts_and_fails(self):
        p, calls, summary = self.run_script(self.repo())
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        creates = [c for c in calls if c[:2] == ["issue", "create"]]
        self.assertEqual(len(creates), 1)
        c = creates[0]
        title = c[c.index("--title") + 1]
        self.assertIn("GO-2099-0001", title)
        self.assertIn("golang.org/x/net", title)
        self.assertEqual(c[c.index("--assignee") + 1], "farhansabbir")
        self.assertEqual([c[i + 1] for i, a in enumerate(c) if a == "--label"], ["bug", "dependencies"])
        body = c[c.index("--body") + 1]
        for want in ("CVE-2099-1234", "v0.99.0", "vuln (main)", "vuln/v0.2.1", "golang.org/x/net/html.Parse", "example.com/vuln.Run"):
            self.assertIn(want, body)
        self.assertNotIn("vuln/v0.2.0", body)  # only the latest tag
        self.assertEqual(len(Slack.posts), 1)
        text = Slack.posts[0]["text"]
        self.assertIn("1 vulnerability called", text)
        self.assertIn("/issues/42|#42> (new)", text)
        self.assertIn("Imported but never called (nothing to do): GO-2099-0002", text)
        self.assertIn("3 modules on main, 2 release tags", text)
        self.assertIn("Scanner: govulncheck@v1.11.0", text)
        self.assertIn("GO-2099-0001", summary)

    def test_latest_tag_is_what_go_get_picks(self):
        _, _, summary = self.run_script(self.repo())
        self.assertIn("`clean/v0.3.0`", summary)          # a release beats the higher clean/v0.10.0-rc.1
        self.assertNotIn("v0.10.0-rc.1", summary)
        self.assertIn("`vuln/v0.2.1`", summary)
        self.assertIn("`never (main)`", summary)
        self.assertNotIn("never/", summary)               # never tagged: main only

    def test_already_open_issue_is_not_duplicated(self):
        p, calls, _ = self.run_script(self.repo(), OPEN_ISSUES=json.dumps([{"number": 7, "title": "Vulnerability GO-2099-0001 in golang.org/x/net: Crash"}]))
        self.assertEqual(p.returncode, 1)
        self.assertFalse([c for c in calls if c[:2] == ["issue", "create"]])
        self.assertIn("/issues/7|#7>", Slack.posts[0]["text"])
        self.assertNotIn("(new)", Slack.posts[0]["text"])

    def test_clean_run_passes_and_lists_stale_issues(self):
        clean = os.path.join(self.tmp, "clean-fixtures.json")
        with open(clean, "w") as f:
            json.dump({}, f)
        p, calls, _ = self.run_script(self.repo(), FIXTURES=clean,
                                      OPEN_ISSUES=json.dumps([{"number": 9, "title": "Vulnerability GO-2098-0005 in x: y"}]))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertFalse([c for c in calls if c[:2] == ["issue", "create"]])
        text = Slack.posts[0]["text"]
        self.assertIn(":white_check_mark: *go-net daily vulnerability check: clean*", text)
        self.assertIn("no longer found", text)
        self.assertIn("#9> GO-2098-0005", text)

    def test_scan_error_fails_and_is_reported(self):
        p, _, _ = self.run_script(self.repo(extra=("broken",)), BREAK="1")
        self.assertEqual(p.returncode, 1)
        self.assertIn("scan error, broken (main): go: loading packages: boom", Slack.posts[0]["text"])

    def test_dry_run_touches_no_issues(self):
        p, calls, summary = self.run_script(self.repo(), DRY_RUN="1", SLACK_WEBHOOK_URL="")
        self.assertEqual(p.returncode, 1)                 # the finding still fails the run
        self.assertEqual(calls, [])                       # gh never called
        self.assertIn("GO-2099-0001", summary)

    def test_json_report_for_other_checks(self):
        out = os.path.join(self.tmp, "report.json")
        self.run_script(self.repo(), REPORT_JSON=out)
        with open(out) as f:
            r = json.load(f)
        self.assertEqual(r["status"], "findings")
        self.assertEqual(r["vulns"][0]["id"], "GO-2099-0001")
        self.assertEqual(r["vulns"][0]["issue"], 42)
        self.assertEqual(r["vulns"][0]["aliases"], ["CVE-2099-1234"])
        self.assertIn("vuln/v0.2.1", r["vulns"][0]["where"])
        self.assertEqual(r["imported"], ["GO-2099-0002"])
        self.assertIn("## go-net daily vulnerability check", r["markdown"])

    def test_without_webhook_it_says_so(self):
        p, _, _ = self.run_script(self.repo(), SLACK_WEBHOOK_URL="")
        self.assertEqual(Slack.posts, [])
        self.assertIn("no SLACK_WEBHOOK_URL secret", p.stdout)

    def test_slack_text_is_escaped(self):
        fx = os.path.join(self.tmp, "esc.json")
        osv = {"osv": {"id": "GO-2099-0003", "summary": "<script> & friends"}}
        f2 = {"finding": {"osv": "GO-2099-0003", "trace": [{"module": "m", "version": "v1", "package": "m/p", "function": "F"}]}}
        with open(fx, "w") as f:
            json.dump({"vuln": [osv, f2]}, f)
        self.run_script(self.repo(), FIXTURES=fx)
        text = Slack.posts[0]["text"]
        self.assertIn("&lt;script&gt; &amp; friends", text)
        self.assertIn("no fix yet", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
