#!/usr/bin/env python3
"""Tests for api-check.py:  python3 .github/scripts/test_api_check.py

A throw-away git repository stands in for go-net, one module for each case,
each tagged and then changed:

  stable     v1.0.0, a function removed            breaking at v1: the check fails
  young      v0.2.0, a parameter added              breaking at v0: allowed, next v0.3.0
  grown      v1.2.3, a function added               next v1.3.0
  inside     v1.0.0, only a function body changed   next v1.0.1
  untouched  v1.0.0, nothing changed                nothing to release
  never      not tagged                             nothing to compare with
  oslinux    v0.1.0, a Linux-only function removed  the change names Linux

Needs Go and apidiff (APIDIFF, or apidiff on PATH): the real tool reads the real
API, so what is tested is what CI runs.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "api-check.py")
APIDIFF = os.environ.get("APIDIFF", "apidiff")

# module: (tag, {file: source at the tag}, {file: source after it; None deletes})
MODULES = {
    "stable": ("v1.0.0", {"s.go": "package stable\n\nfunc Keep() {}\n\nfunc Gone() {}\n"},
               {"s.go": "package stable\n\nfunc Keep() {}\n"}),
    "young": ("v0.2.0", {"y.go": "package young\n\nfunc F() {}\n"},
              {"y.go": "package young\n\nfunc F(n int) { _ = n }\n"}),
    "grown": ("v1.2.3", {"g.go": "package grown\n\nfunc A() {}\n"},
              {"g.go": "package grown\n\nfunc A() {}\n\nfunc B() {}\n"}),
    "inside": ("v1.0.0", {"i.go": "package inside\n\nfunc A() int { return 1 }\n"},
               {"i.go": "package inside\n\nfunc A() int { return 2 }\n"}),
    "untouched": ("v1.0.0", {"u.go": "package untouched\n\nfunc A() {}\n"}, {}),
    "never": (None, {"n.go": "package never\n\nfunc A() {}\n"}, {"n.go": "package never\n\nfunc B() {}\n"}),
    "oslinux": ("v0.1.0", {"o.go": "package oslinux\n\nfunc A() {}\n", "o_linux.go": "package oslinux\n\nfunc L() {}\n"},
                {"o_linux.go": None}),
}


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                    "-c", "tag.gpgsign=false"] + list(args), cwd=repo, check=True, capture_output=True)


def write(repo, module, files):
    for name, src in files.items():
        path = os.path.join(repo, module, name)
        if src is None:
            os.remove(path)
        else:
            with open(path, "w") as f:
                f.write(src)


def make_repo(root):
    """The repository, its tags made and every module changed after them, committed."""
    repo = os.path.join(root, "repo")
    os.makedirs(os.path.join(repo, ".github", "scripts"))
    shutil.copy(SCRIPT, os.path.join(repo, ".github", "scripts", "api-check.py"))
    git(repo, "init", "-q")
    for module, (_, before, _) in MODULES.items():
        os.makedirs(os.path.join(repo, module))
        write(repo, module, {"go.mod": "module example.com/%s\n\ngo 1.27\n" % module})
        write(repo, module, before)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "tagged")
    for module, (tag, _, _) in MODULES.items():
        if tag:
            git(repo, "tag", "%s/%s" % (module, tag))
    for module, (_, _, after) in MODULES.items():
        write(repo, module, after)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "changed")
    return repo


def check(repo):
    env = dict(os.environ, APIDIFF=APIDIFF, GOFLAGS="", GOTOOLCHAIN="local")
    env.pop("GITHUB_STEP_SUMMARY", None)
    p = subprocess.run([sys.executable, "-B", os.path.join(repo, ".github", "scripts", "api-check.py")],
                       cwd=repo, env=env, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def row(out, module):
    for line in out.splitlines():
        if line.startswith("| %s |" % module):
            return line
    return ""


class APICheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which(APIDIFF) is None and not os.path.isfile(APIDIFF):
            raise RuntimeError("apidiff not found: go install golang.org/x/exp/cmd/apidiff@<the version in ci.yaml>, or set APIDIFF")
        cls.tmp = tempfile.mkdtemp(prefix="test-api-check-")
        cls.repo = make_repo(cls.tmp)
        cls.code, cls.out, cls.err = check(cls.repo)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_a_break_at_v1_fails_the_check(self):
        self.assertEqual(self.code, 1, self.out + self.err)
        self.assertIn("NOT ALLOWED", row(self.out, "stable"))
        self.assertIn("v2.0.0, as a new module path (/v2)", row(self.out, "stable"))
        self.assertIn("- breaking: `Gone: removed`", self.out)
        self.assertIn("stable changed an API released at v1", self.err)

    def test_a_break_at_v0_is_allowed_and_asks_for_a_minor_version(self):
        r = row(self.out, "young")
        self.assertIn("**1 breaking**", r)
        self.assertNotIn("NOT ALLOWED", r)
        self.assertIn("v0.3.0", r)
        self.assertNotIn("young", self.err)

    def test_an_addition_asks_for_a_minor_version(self):
        self.assertIn("| 1 added | v1.3.0 |", row(self.out, "grown"))
        self.assertIn("- added: `B: added`", self.out)

    def test_a_change_inside_a_function_is_a_patch(self):
        self.assertIn("| no change to the API | v1.0.1 |", row(self.out, "inside"))

    def test_a_module_unchanged_since_its_tag_has_nothing_to_release(self):
        self.assertIn("| no change since the tag | - |", row(self.out, "untouched"))

    def test_a_module_never_tagged_is_listed(self):
        self.assertIn("| never tagged |", row(self.out, "never"))

    def test_a_change_on_one_system_names_it(self):
        self.assertIn("- breaking: `L: removed (linux)`", self.out)
        self.assertIn("v0.2.0", row(self.out, "oslinux"))

    def test_the_worktrees_are_removed(self):
        trees = subprocess.run(["git", "worktree", "list"], cwd=self.repo, capture_output=True, text=True).stdout
        self.assertEqual(len(trees.strip().splitlines()), 1, trees)

    def test_no_break_at_v1_passes(self):
        repo = os.path.join(self.tmp, "fixed")
        shutil.copytree(self.repo, repo)
        write(repo, "stable", {"s.go": MODULES["stable"][1]["s.go"]})
        git(repo, "commit", "-q", "-am", "Gone is back")
        code, out, err = check(repo)
        self.assertEqual(code, 0, out + err)
        self.assertIn("**1 breaking**", row(out, "young"))

    def test_an_api_that_cannot_be_read_is_exit_2(self):
        repo = os.path.join(self.tmp, "broken")
        shutil.copytree(self.repo, repo)
        write(repo, "grown", {"g.go": "package grown\n\nfunc A( {}\n"})
        git(repo, "commit", "-q", "-am", "does not build")
        code, out, err = check(repo)
        self.assertEqual(code, 2, out + err)
        self.assertIn("**could not be read**", row(out, "grown"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
