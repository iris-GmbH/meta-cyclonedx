# SPDX-License-Identifier: MIT
"""Disposable Git repositories and controlled fixtures for the backport tests.

Everything is built under pytest's ``tmp_path`` so the engine's CLI seam
can be driven end to end without touching this repository, the network,
or the developer's git and ``gh`` configuration.  The shape mirrors the
real layer: a bare "upstream" with ``main`` plus release branches that
share a byte-identical renderer (ADR-0014) but diverge in the BitBake
adapter (ADR-0013), a clone that pushes to it, a release-table fixture
renderer (HTML and Markdown), and a recording fake ``gh``.
"""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ENGINE = REPO_ROOT / ".agents" / "skills" / "backport" / "scripts" / "backport.py"

RENDERER = "lib/meta_cyclonedx.py"
ADAPTER = "classes/cyclonedx-export.bbclass"
RENDERER_CONTENT = b"def render(doc):\n    return {'components': []}\n"
ADAPTER_CONTENT = b'SUMMARY = "CycloneDX export"\nEXPORT_MODE = "base"\n'

#: Rows for the controlled release-table fixture; the shape of the live
#: "Current Release Series" section, never its content.  It holds Active
#: Development and the supported series, and nothing else: the live page
#: lists end-of-life series under "Previous Release Series" only, and this
#: fixture mirrors that.
RELEASE_ROWS = [
    ("Garburn", "6.2", "Active Development"),
    ("Blacksail", "6.1", "Stable Release until Apr. 2027"),
    ("Wrynose", "6.0", "LTS until Apr. 2030"),
    ("Scarthgap", "5.0", "LTS until Apr. 2028"),
]
#: Rows the live site lists under "Previous Release Series" only - the
#: Whinlatter-shaped recent EOL series first, an older one after; the HTML
#: fixture carries them in a second table, the Markdown one appends them.
#: A run may not read *targets* out of this section; its only legitimate
#: use is resolving a series the caller requested explicitly with
#: ``--include-eol``, which comes back with its real EOL status.
EOL_ROWS = [
    ("Whinlatter", "5.1", "EOL in Apr. 2026"),
    ("Mickledore", "5.2", "EOL in Nov. 2025"),
]

#: The denial text the real remote produces (verified in repo-facts.md);
#: sandbox push rejections replay it from a pre-receive hook.
PUSH_DENIED_TEXT = (
    "remote: Permission to iris-GmbH/meta-cyclonedx.git denied to Jasper-Ben.\n"
    "fatal: The requested URL returned error: 403"
)


def _env(root):
    """A child environment with nothing of the developer's git or backport
    configuration in it.  Starting from ``os.environ`` would let an inherited
    ``META_CX_*`` point the engine at another repository, table or facts file,
    and ``GIT_DIR``/``GIT_CONFIG*``/authorship variables would let the
    surrounding checkout, the developer's identity or their clock reach into a
    scenario, so only a scrubbed base is passed down."""
    root = Path(root)
    (root / "home").mkdir(parents=True, exist_ok=True)
    empty_config = root / "gitconfig"
    empty_config.write_text("")
    drop = ("META_CX_", "GIT_", "GH_", "GITHUB_", "SSH_")
    drop_exact = {"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS",
                  "CURL_HOME", "SSH_AUTH_SOCK", "GIT_DIR", "GIT_WORK_TREE"}
    env = {key: value for key, value in os.environ.items()
           if not (key.upper().startswith(drop) or key.upper() in drop_exact)}
    env["HOME"] = str(root / "home")
    env["XDG_CONFIG_HOME"] = str(root / "home" / ".config")
    env["GIT_CONFIG_GLOBAL"] = str(empty_config)
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    # fixed identity and clock: scenarios are reproducible and never borrow
    # the developer's name, e-mail or commit dates
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Backport Tester"
        env[f"GIT_{role}_EMAIL"] = "backport-tester@example.invalid"
    env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = \
        "2026-01-01T00:00:00 +0000"
    env["GIT_PAGER"] = "cat"
    env["GIT_MERGE_AUTOEDIT"] = "no"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_COUNT"] = "0"
    env["GH_TOKEN"] = env["GITHUB_TOKEN"] = ""
    return env


class Sandbox:
    """A disposable upstream/clone pair with release branches and fixtures."""

    def __init__(self, root, releases=("scarthgap", "wrynose", "blacksail")):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.env = _env(self.root)
        self.upstream = self.root / "upstream.git"
        self.clone = self.root / "clone"
        self.releases = tuple(releases)
        self.bindir = self.root / "bin"
        self.bindir.mkdir(exist_ok=True)
        self.gh_log = self.root / "gh-calls.jsonl"
        self.gh_mode = "ok"
        self.pr_json = None
        #: JSON declaring upstream-layer availability per release (ticket #190);
        #: None means the engine is told nothing, which means no obstacle.
        self.layer_facts = None
        self._patch_seq = 0
        install_fake_gh(self)

        self._git("init", "--bare", "-b", "main", str(self.upstream))
        self._git("init", str(self.clone))
        self._git("symbolic-ref", "HEAD", "refs/heads/main", cwd=self.clone)
        self._git("remote", "add", "origin", str(self.upstream), cwd=self.clone)
        self._commit(self.clone, "lib/meta_cyclonedx.py", RENDERER_CONTENT,
                     "meta_cyclonedx: Add the renderer")
        self._commit(self.clone, ADAPTER, ADAPTER_CONTENT,
                     "cyclonedx-export: Add the adapter")
        self._git("push", "-q", "origin", "main", cwd=self.clone)
        for release in self.releases:
            self._git("checkout", "-qb", release, cwd=self.clone)
            self._commit(self.clone, ADAPTER,
                         f"# {release} release configuration\n".encode()
                         + ADAPTER_CONTENT,
                         f"cyclonedx-export: Configure the {release} branch")
            self._git("push", "-q", "origin", release, cwd=self.clone)
            self._git("checkout", "-q", "main", cwd=self.clone)
        # the shared renderer is byte-identical everywhere at this point
        self.write_release_table()

    # --- git plumbing helpers -------------------------------------------------

    def _git(self, *args, cwd=None):
        return self._run(["git", *args], cwd=cwd or self.root)

    def _run(self, args, cwd=None, env=None, binary=False, timeout=None):
        return subprocess.run([str(a) for a in args],
                              cwd=str(cwd) if cwd else None,
                              env=env or self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=not binary, timeout=timeout)

    def observe(self, branch):
        """Fetch a prepared branch into an observation tag and return it."""
        ref = f"refs/tags/obs-{branch.replace('/', '-')}"
        fetched = self._git("fetch", "-q", "origin",
                            f"+refs/heads/{branch}:{ref}", cwd=self.clone)
        assert fetched.returncode == 0, fetched.stderr
        return ref

    def commits_on(self, release, ref):
        """Subjects and bodies of what an observed branch adds to ``release``."""
        log = self._git("log", "--format=%s%x00%b%x00",
                        f"{self.remote_head(release)}..{ref}", cwd=self.clone)
        assert log.returncode == 0, log.stderr
        parts = log.stdout.split("\0")
        assert not parts[-1].strip(), log.stdout
        return [{"subject": parts[i].strip(), "body": parts[i + 1]}
                for i in range(0, len(parts) - 1, 2)]

    def blob_bytes(self, rev, path, cwd=None):
        """The exact bytes ``path`` holds in ``rev``, read straight from the
        object store.  ``git show`` and a checkout both run end-of-line
        filters, so byte identity (ADR-0014) is asserted on these bytes or on
        the blob id, never on decoded text."""
        proc = self._run(["git", "cat-file", "blob", f"{rev}:{path}"],
                         cwd=cwd or self.clone, binary=True)
        assert proc.returncode == 0, f"{rev}:{path}: {proc.stderr}"
        return proc.stdout

    def blob_id(self, rev, path, cwd=None):
        """The blob id of ``path`` in ``rev`` - the same value the engine
        reports in ``renderer.blob``/``expected``, so parity is comparable."""
        proc = self._run(["git", "rev-parse", "--revs-only", f"{rev}:{path}"],
                         cwd=cwd or self.clone)
        assert proc.returncode == 0 and proc.stdout, \
            f"{rev}:{path}: {proc.stderr}"
        return proc.stdout.decode().strip()

    def _commit(self, cwd, path, content, subject, trailers=()):
        target = Path(cwd) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes)
                           else content.encode())
        self._git("add", "--all", cwd=cwd)
        message = subject
        for trailer in trailers:
            message += f"\n\n{trailer}"
        proc = self._git("commit", "-q", "--no-gpg-sign", "-m", message, cwd=cwd)
        assert proc.returncode == 0, proc.stderr
        return self.rev_parse("HEAD", cwd=cwd)

    # --- observable state helpers ----------------------------------------------

    def rev_parse(self, rev, cwd=None):
        proc = self._git("rev-parse", rev, cwd=cwd or self.clone)
        assert proc.returncode == 0, f"{rev}: {proc.stderr}"
        return proc.stdout.strip()

    def remote_branches(self):
        proc = self._git("ls-remote", "--heads", str(self.upstream))
        assert proc.returncode == 0, proc.stderr
        return sorted(line.split("\t", 1)[1].removeprefix("refs/heads/")
                      for line in proc.stdout.splitlines()
                      if "\t" in line and "HEAD" not in line)

    def show(self, rev, path, cwd=None):
        """The exact bytes ``path`` holds in ``rev``.  Neither ``git show`` nor
        a checkout may be used here: both run end-of-line filters, which would
        let a CRLF-mangled file look byte-identical (ADR-0014)."""
        return self.blob_bytes(rev, path, cwd=cwd)

    def remote_head(self, branch):
        """The tip the maintained remote holds for ``branch``."""
        proc = self._git("ls-remote", "--heads", str(self.upstream),
                         f"refs/heads/{branch}")
        assert proc.returncode == 0, proc.stderr
        return proc.stdout.split("\t", 1)[0].strip()

    def gh_calls(self):
        if not self.gh_log.exists():
            return []
        return [json.loads(line) for line in
                self.gh_log.read_text().splitlines() if line.strip()]

    # --- scenario builders ------------------------------------------------------

    def add_dev_commit(self, subject="cyclonedx-export: Add optional components",
                       path="classes/extra-components.inc",
                       content=b"OPTIONAL_COMPONENTS ??= \"\"\n",
                       trailers=("+semver: feature",), push=True):
        """Commit a straightforward change on development (new file, so the
        release-local adapter divergence never conflicts)."""
        sha = self._commit(self.clone, path, content, subject, trailers)
        if push:
            self._git("push", "-q", "origin", "main", cwd=self.clone)
        return sha

    def add_dev_mode_change(self, path, subject="scripts: Make the helper run",
                            executable=True, trailers=("+semver: patch",),
                            push=True):
        """Commit a mode-only change on development: the same bytes, recorded
        differently.  A blob comparison cannot see it."""
        target = self.clone / path
        if not target.exists():
            raise AssertionError(f"{path} is not in the development checkout")
        os.chmod(target, 0o755 if executable else 0o644)
        sha = self._commit(self.clone, path, target.read_bytes(), subject,
                           trailers)
        if push:
            self._git("push", "-q", "origin", "main", cwd=self.clone)
        return sha

    def mode_at(self, rev, path):
        """The mode ``path`` is recorded with in ``rev``."""
        out = self._git("ls-tree", rev, "--", path, cwd=self.clone).stdout
        assert out.strip(), f"{path} is not in {rev}"
        return out.split()[0]

    def add_dev_change(self, subject, files, trailers=("+semver: feature",),
                       push=True):
        """One development commit that touches several files at once (the
        shape of a feature that edits the renderer and wires it up together).
        ``files`` maps a path to its new content."""
        for path, content in files.items():
            target = self.clone / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content if isinstance(content, bytes)
                               else content.encode())
        self._git("add", "--all", cwd=self.clone)
        message = subject
        for trailer in trailers:
            message += f"\n\n{trailer}"
        proc = self._git("commit", "-q", "--no-gpg-sign", "-m", message,
                         cwd=self.clone)
        assert proc.returncode == 0, proc.stderr
        sha = self.rev_parse("HEAD")
        if push:
            self._git("push", "-q", "origin", "main", cwd=self.clone)
        return sha

    def add_feature_branch_commit(self, subject="feature: not merged yet"):
        self._git("checkout", "-qb", "feature/unmerged", "main", cwd=self.clone)
        sha = self._commit(self.clone, "classes/unmerged.inc",
                           b"# never merged\n", subject)
        self._git("push", "-q", "origin", "feature/unmerged", cwd=self.clone)
        self._git("checkout", "-q", "main", cwd=self.clone)
        return sha

    def add_merged_pr(self, number, squash=False, resolution=None,
                      list_omits_last=False, merge_resolution=None):
        """Merge (or squash-merge) a feature branch into main and script the
        matching ``gh pr view`` answer.

        ``resolution`` adds a third commit to the branch - what the author
        pushed to resolve a conflict - and ``list_omits_last`` makes the
        scripted ``gh`` answer leave it out; GitHub's commit list can lag
        behind what actually landed after a force-push, and the pull request is
        then only fully described by development history."""
        self._git("checkout", "-qb", f"pr{number}", "main", cwd=self.clone)
        first = self._commit(self.clone, "classes/feature-a.inc",
                             b"A = \"1\"\n",
                             "cyclonedx-export: Add feature switch A",
                             ("+semver: feature",))
        second = self._commit(self.clone, "classes/feature-a.inc",
                              b"A = \"1\"\nB = \"2\"\n",
                              "cyclonedx-export: Extend feature switch A")
        landed = [first, second]
        if resolution is not None:
            path, content = resolution
            landed.append(self._commit(
                self.clone, path, content,
                f"cyclonedx-export: Resolve the feature branch conflict "
                f"(#{number})"))
        head_branch = f"pr{number}"
        self._git("push", "-q", "origin", head_branch, cwd=self.clone)
        self._git("checkout", "-q", "main", cwd=self.clone)
        if merge_resolution is not None:
            # the resolution is made *in the merge commit itself*: content
            # that exists nowhere but the merge's own combined diff, the
            # shape a conflict resolution genuinely has
            self._git("merge", "-q", "--no-ff", "--no-commit", "-m",
                      f"Merge pull request #{number} from feature",
                      head_branch, cwd=self.clone)
            path, content = merge_resolution
            target = self.clone / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content if isinstance(content, bytes)
                               else content.encode())
            self._git("add", "--all", cwd=self.clone)
            self._git("commit", "-q", "--no-gpg-sign", "-m",
                      f"Merge pull request #{number} from feature",
                      cwd=self.clone)
            self._git("push", "-q", "origin", "main", cwd=self.clone)
            merge = self.rev_parse("HEAD")
        elif squash:
            self._git("merge", "-q", "--squash", head_branch, cwd=self.clone)
            self._git("commit", "-q", "-m",
                      f"cyclonedx-export: Add feature switches (#{number})",
                      cwd=self.clone)
            self._git("push", "-q", "origin", "main", cwd=self.clone)
            merge = self.rev_parse("HEAD")
        else:
            self._git("merge", "-q", "--no-ff", "-m",
                      f"Merge pull request #{number} from feature",
                      head_branch, cwd=self.clone)
            self._git("push", "-q", "origin", "main", cwd=self.clone)
            merge = self.rev_parse("HEAD")
        self.pr_json = self.root / f"pr{number}.json"
        self.pr_json.write_text(json.dumps({
            "number": number,
            "state": "MERGED",
            "mergedAt": "2026-01-01T00:00:00Z",
            "mergeCommit": {"oid": merge},
            "commits": [{"oid": oid,
                         "messageHeadline": f"landed commit {oid[:7]}"}
                        for oid in (landed[:-1] if list_omits_last
                                    else landed)],
            "baseRefName": "main",
            "url": f"https://github.com/iris-GmbH/meta-cyclonedx/pull/{number}",
        }) + "\n")
        return merge, landed

    def script_merged_pr(self, number, oids, merge=None, headlines=None):
        """Script the ``gh pr view`` answer for commits already on main
        (a fast-forward merge leaves no merge commit of its own).  ``merge``
        names the landed commit when it is not the last reviewed one, which is
        what a squash merge looks like.  ``headlines`` overrides the commit
        subjects gh echoes, which is how a clone that never saw the reviewed
        objects still has a subject to go by."""
        self.pr_json = self.root / f"pr{number}.json"
        self.pr_json.write_text(json.dumps({
            "number": number,
            "state": "MERGED",
            "mergedAt": "2026-01-01T00:00:00Z",
            "mergeCommit": {"oid": merge or oids[-1]},
            "commits": [{"oid": oid,
                         "messageHeadline": (headlines or {}).get(
                             oid, f"landed commit {oid[:7]}")}
                        for oid in oids],
            "baseRefName": "main",
            "url": f"https://github.com/iris-GmbH/meta-cyclonedx/pull/{number}",
        }) + "\n")
        return oids[-1]

    def add_unmerged_pr(self, number):
        head = self.add_feature_branch_commit()
        self.pr_json = self.root / f"pr{number}.json"
        self.pr_json.write_text(json.dumps({
            "number": number,
            "state": "OPEN",
            "mergedAt": None,
            "mergeCommit": None,
            "commits": [{"oid": head, "messageHeadline": "not merged yet"}],
            "baseRefName": "main",
            "url": f"https://github.com/iris-GmbH/meta-cyclonedx/pull/{number}",
        }) + "\n")

    def diverge_renderer_on(self, release):
        """Give one release branch release-local renderer content (the
        ADR-0014 defect the parity check must catch)."""
        wt = self.root / f"wt-{release}"
        self._git("worktree", "add", "-q", str(wt), release, cwd=self.clone)
        self._commit(wt, RENDERER,
                     RENDERER_CONTENT + b"# release-local edit\n",
                     "meta_cyclonedx: Release-local renderer edit (defect)")
        self._git("push", "-q", "origin", release, cwd=wt)
        self._git("worktree", "remove", "--force", str(wt), cwd=self.clone)

    def squash_backport_onto(self, release, path, content, subject):
        """Give a release branch the *content* of a development change as one
        squash commit: same bytes, different oids, and no patch that matches
        any development commit."""
        return self._backport_onto(release, lambda wt: self._commit(
            wt, path, content, subject))

    def revert_on(self, release, commit):
        """Revert ``commit``'s content on ``release`` again: the branch keeps
        the patch in its history while its files say something else now."""
        return self._backport_onto(
            release, lambda wt: self._asserted(
                self._git("revert", "--no-edit", commit, cwd=wt)))

    def cherry_pick_onto(self, release, commit):
        """Give a release branch a straight ``git cherry-pick -x`` of
        ``commit``: patch-equivalent to development under a different oid."""
        return self._backport_onto(
            release, lambda wt: self._asserted(
                self._git("cherry-pick", "-x", commit, cwd=wt)))

    def _backport_onto(self, release, action):
        """Run ``action`` on top of what the remote currently holds for
        ``release`` and publish the result, so a seeded backport, revert or
        sync starts from the tip the engine will fetch - the local branch ref
        only follows after, as it would in a real clone."""
        wt = self.root / f"wt-seed-{release}"
        self._git("worktree", "add", "-q", "--detach", str(wt),
                  self.remote_head(release), cwd=self.clone)
        action(wt)
        sha = self.rev_parse("HEAD", cwd=wt)
        self._git("push", "-q", "origin", f"HEAD:refs/heads/{release}",
                  cwd=wt)
        self._git("worktree", "remove", "--force", str(wt), cwd=self.clone)
        self._git("fetch", "-q", "origin",
                  f"+refs/heads/{release}:refs/heads/{release}",
                  cwd=self.clone)
        return sha

    def _asserted(self, proc):
        assert proc.returncode == 0, proc.stderr
        return proc

    def deny_push_to_matching(self, pattern):
        """Make pushes to refs matching the shell ``pattern`` fail with the
        real remote's permission-denied text."""
        denial = self.root / "push-denied.txt"
        denial.write_text(PUSH_DENIED_TEXT + "\n")
        hook = self.upstream / "hooks" / "pre-receive"
        hook.write_text(
            "#!/bin/sh\n"
            'while read local_oid remote_oid refname; do\n'
            f'  case "$refname" in {pattern})\n'
            f'    cat "{denial}" >&2\n'
            '    exit 1;;\n'
            '  esac\n'
            "done\n"
            "exit 0\n"
        )
        hook.chmod(0o755)

    def table_that_moves_the_remote(self, branch, rev, name=None):
        """A release table whose first read also advances ``branch`` on the
        remote to ``rev``, returned as the path to pass as ``--release-table``.

        ``probe`` lists the remote once and only later fetches each release
        branch, so anything pushed in between is the difference between the
        advertised tip and the fetched one.  The FIFO hands the table over
        exactly at that moment: the writer blocks until the engine opens it
        for reading, pushes, and only then writes the bytes.  Without a reader
        it gives up, so a scenario that never reaches the table fails instead
        of hanging."""
        name = name or f"releases-{branch}.fifo"
        fifo = self.root / name
        if not fifo.exists():
            os.mkfifo(str(fifo))
        text = self.release_table.read_text()

        def mover():
            deadline = time.time() + 20
            while True:
                try:
                    fd = os.open(str(fifo), os.O_WRONLY | os.O_NONBLOCK)
                except OSError:
                    if time.time() > deadline:
                        return
                    time.sleep(0.01)
                    continue
                break
            self._git("push", "-q", "origin",
                      f"{rev}:refs/heads/{branch}", cwd=self.clone)
            os.write(fd, text.encode())
            os.close(fd)

        thread = threading.Thread(target=mover, daemon=True)
        thread.start()
        return fifo

    def write_layer_facts(self, facts, name="layer-facts.json"):
        """Declare what each release's upstream layers do *not* provide.  The
        engine never invents availability, so a dependency obstacle exists in
        a scenario only when a facts file says so."""
        path = self.root / name
        path.write_text(json.dumps({"releases": facts}, indent=2) + "\n")
        self.layer_facts = path
        return path

    def release_patch(self, release, path, content, name=None):
        """A patch that puts ``content`` at ``path`` relative to ``release``'s
        current tip: what a maintainer authors as the release-specific
        adaptation for a dependency gap."""
        self._patch_seq += 1
        worktree = self.root / f"wt-patch-{release}-{self._patch_seq}"
        self._git("worktree", "add", "-q", "--detach", str(worktree),
                  self.rev_parse(release), cwd=self.clone)
        target = worktree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes)
                           else content.encode())
        # intent-to-add, so a patch for a new file is a patch too
        self._git("add", "-A", cwd=worktree)
        proc = self._git("diff", "--binary", "--cached", "--", path,
                        cwd=worktree)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip(), f"no difference to patch on {release}"
        self._git("worktree", "remove", "--force", str(worktree),
                  cwd=self.clone)
        patch = self.root / (name
                             or f"adaptation-{release}-{self._patch_seq}.patch")
        patch.write_text(proc.stdout)
        return patch

    def dev_patch(self, path, content, name=None):
        """A patch that puts ``content`` at ``path`` relative to the current
        development tip: the shared change a prerequisite branch carries
        (ticket #191)."""
        return self.release_patch("main", path, content, name=name)

    def merge_into_development(self, branch):
        """Merge a prepared local branch into development and publish it:
        what the maintainer does after reviewing a prerequisite (#191)."""
        self._git("checkout", "-q", "main", cwd=self.clone)
        merged = self._git("merge", "--no-ff", "-m",
                           f"Merge {branch} into main", branch, cwd=self.clone)
        assert merged.returncode == 0, merged.stderr
        self._git("push", "-q", "origin", "main", cwd=self.clone)
        return self.rev_parse("HEAD")

    def worktree_paths(self):
        """The worktree paths this clone currently has registered."""
        proc = self._git("worktree", "list", "--porcelain", cwd=self.clone)
        assert proc.returncode == 0, proc.stderr
        return sorted(line[len("worktree "):] for line
                      in proc.stdout.splitlines()
                      if line.startswith("worktree "))

    def write_release_table(self, fmt="html", rows=RELEASE_ROWS,
                            eol_rows=EOL_ROWS, name=None):
        if name is None:
            name = f"releases.{fmt}"
        path = self.root / name
        if fmt == "html":
            parts = [
                "<html><body>",
                "<h2 id=\"current\">Current Release Series</h2>",
                "<table>",
                "<tr><th>Codename</th><th>Series Version</th><th>Status</th>"
                "<th>Maintained By</th></tr>",
            ]
            for codename, series, status in rows:
                parts.append(
                    f"<tr><td>{codename}</td><td>{series}</td>"
                    f"<td>{status}</td><td>Yocto Project</td></tr>")
            parts.append("</table>")
            if eol_rows:
                parts += ["<h2>Previous Release Series</h2>", "<table>",
                          "<tr><th>Codename</th><th>Series Version</th>"
                          "<th>Status</th></tr>"]
                for codename, series, status in eol_rows:
                    parts.append(
                        f"<tr><td>{codename}</td><td>{series}</td>"
                        f"<td>{status}</td></tr>")
                parts.append("</table>")
            parts.append("</body></html>")
            path.write_text("\n".join(parts) + "\n")
        elif fmt == "markdown":
            lines = ["# Releases", "",
                     "## Current Release Series", "",
                     "| Codename | Series Version | Status |",
                     "| --- | --- | --- |"]
            lines += [f"| {c} | {s} | {st} |" for c, s, st in rows]
            if eol_rows:
                lines += ["", "## Previous Release Series", "",
                          "| Codename | Series Version | Status |",
                          "| --- | --- | --- |"]
                lines += [f"| {c} | {s} | {st} |" for c, s, st in eol_rows]
            path.write_text("\n".join(lines) + "\n")
        else:
            raise ValueError(fmt)
        self.release_table = path
        return path

    # --- driving the engine -----------------------------------------------------

    def run(self, subcommand, *args, check_command="true", release_table=None,
            layer_facts="default", extra_env=None, timeout=120,
            acceptance_command=None):
        """Drive the engine CLI.  ``layer_facts`` defaults to whatever
        ``write_layer_facts`` last declared; pass ``None`` to run without the
        seam even when a facts file exists."""
        if layer_facts == "default":
            layer_facts = self.layer_facts
        if layer_facts is not None:
            args = (*args, "--layer-facts", str(layer_facts))
        env = dict(self.env)
        env["PATH"] = str(self.bindir) + os.pathsep + env["PATH"]
        env["META_CX_REPO"] = str(self.clone)
        env["META_CX_CHECK_COMMAND"] = check_command
        if acceptance_command is not None:
            env["META_CX_ACCEPTANCE_COMMAND"] = str(acceptance_command)
        env["META_CX_RELEASE_TABLE"] = str(
            release_table if release_table is not None else self.release_table)
        env["GH_LOG"] = str(self.gh_log)
        env["GH_FAKE_GH_MODE"] = self.gh_mode
        if self.pr_json is not None:
            env["GH_FAKE_PR_JSON"] = str(self.pr_json)
        if extra_env:
            env.update({key: str(value) for key, value in extra_env.items()})
        proc = self._run([sys.executable, str(ENGINE), subcommand, *args],
                         cwd=self.clone, env=env, timeout=timeout)
        try:
            proc.report = json.loads(proc.stdout)
        except (json.JSONDecodeError, ValueError):
            proc.report = None
        return proc


def install_fake_gh(sandbox, mode="ok"):
    gh = sandbox.bindir / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "args = sys.argv[1:]\n"
        "with open(os.environ['GH_LOG'], 'a') as fh:\n"
        "    fh.write(json.dumps(args) + '\\n')\n"
        "mode = os.environ.get('GH_FAKE_GH_MODE', 'ok')\n"
        "if args[:2] == ['pr', 'view']:\n"
        "    path = os.environ.get('GH_FAKE_PR_JSON', '')\n"
        "    if not path or not os.path.exists(path):\n"
        "        sys.stderr.write('HTTP 404: Could not resolve pull request\\n')\n"
        "        sys.exit(1)\n"
        "    sys.stdout.write(open(path).read())\n"
        "    sys.exit(0)\n"
        "if args[:2] == ['pr', 'create']:\n"
        "    if mode == 'pr-denied':\n"
        "        sys.stderr.write('HTTP 403: Resource not accessible by "
        "integration (Permission to iris-GmbH/meta-cyclonedx.git denied)\\n')\n"
        "        sys.exit(1)\n"
        "    sys.stdout.write('https://github.com/iris-GmbH/meta-cyclonedx/pull"
        "/900\\n')\n"
        "    sys.exit(0)\n"
        "sys.exit(0)\n"
    )
    gh.chmod(0o755)
    sandbox.gh_mode = mode
    return sandbox
