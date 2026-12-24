# SPDX-License-Identifier: MIT
"""End-to-end tests for the backport workflow (ticket #188).

The seam is the engine CLI, driven as a subprocess against the
disposable repositories from ``backport_sandbox``: every assertion
observes branches, commits, pushed refs, file bytes, recorded ``gh``
argv, or the JSON report.  Nothing here reads SKILL.md, and nothing
here touches the network.
"""
import json
import os

from backport_sandbox import (ADAPTER, ENGINE, RELEASE_ROWS, RENDERER,
                              RENDERER_CONTENT, Sandbox)


# --- the straightforward path -------------------------------------------------


def test_merged_dev_commit_backports_to_every_supported_release(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("run", "--source", sha)
    assert res.returncode == 0, res.stderr
    rep = res.report
    assert rep["status"] == "complete", rep
    assert rep["development_branch"] == "main"
    assert rep["source"]["merged"] is True
    assert rep["source"]["commits"] == [
        {"id": sha, "subject": "cyclonedx-export: Add optional components"},
    ] or [c["id"] for c in rep["source"]["commits"]] == [sha]

    by_release = {t["release"]: t for t in rep["targets"]}
    assert set(by_release) == {"scarthgap", "wrynose", "blacksail"}, (
        "LTS and stable releases are targets; Active Development is not")
    assert rep["excluded"] == [] and rep["missing"] == [], (
        "the current section lists no other series to exclude")
    assert "garburn" not in by_release

    remote = set(sb.remote_branches())
    for release, target in by_release.items():
        branch = f"backport/{short}-{release}"
        assert target["branch"] == branch
        assert target["decision"] == "backport"
        assert f"backport/{short}-{release}" in remote, (
            f"{release}: prepared branch was never pushed")
        assert target["push"] == {
            **target["push"],
            "attempted": True, "result": "pushed", "remote_branch": branch,
        }
        assert target["pull_request"]["result"] == "created"
        assert target["pull_request"]["base"] == release
        assert target["pull_request"]["url"].startswith("https://")
        assert target["renderer"] == {
            **target["renderer"],
            "identical": True,
            "expected": target["renderer"]["blob"],
        }
        # the cherry-picked commit: real content, provenance, kept trailers
        sb._git("fetch", "-q", "origin",
                f"+refs/heads/{branch}:refs/tags/obs-{release}",
                cwd=sb.clone)
        assert sb.show(f"obs-{release}",
                       "classes/extra-components.inc") == (
            b'OPTIONAL_COMPONENTS ??= ""\n')
        message = _commit_message(sb, f"obs-{release}")
        assert f"(cherry picked from commit {sha})" in message
        assert "+semver: feature" in message, (
            "the source's semantic-version trailer must survive")
        # the shared renderer stayed byte-identical to development
        assert sb.show(f"obs-{release}", RENDERER) == RENDERER_CONTENT
        # release-local adapter content (ADR-0013) survived
        assert sb.show(f"obs-{release}", ADAPTER).startswith(
            f"# {release} release configuration\n".encode())
        # the branch was cut from the release tip, not from development
        assert f"{release}" in remote

        results = {c["name"]: c for c in target["checks"]}
        assert results["repository-checks"]["result"] == "passed"
        assert results["repository-checks"]["command"] == "true"
        assert results["yocto-acceptance-build"]["result"] == "not-run"
        assert results["yocto-acceptance-build"]["detail"], (
            "unrun acceptance builds need a stated reason")

    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert len(created) == 3
    for release, _ in by_release.items():
        call = next(c for c in created if f"--base" in c
                    and c[c.index("--base") + 1] == release)
        assert call[call.index("--head") + 1] == f"backport/{short}-{release}"
        assert call[call.index("--repo") + 1] == "upstream"


def test_merged_pull_request_backports_its_commits(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    merge, (first, second) = sb.add_merged_pr(179)
    short = first[:7]

    res = sb.run("run", "--source", "#179")
    assert res.returncode == 0, res.stderr
    rep = res.report
    assert rep["status"] == "complete", rep
    assert rep["source"]["kind"] == "pull"
    assert rep["source"]["pr"] == 179
    assert [c["id"] for c in rep["source"]["commits"]] == [first, second]

    assert any(c[:3] == ["pr", "view", "179"] for c in sb.gh_calls())
    remote = set(sb.remote_branches())
    for release in ("scarthgap", "wrynose", "blacksail"):
        branch = f"backport/{short}-{release}"
        assert branch in remote
        sb._git("fetch", "-q", "origin",
                f"+refs/heads/{branch}:refs/tags/obs-{release}",
                cwd=sb.clone)
        message = _commit_message(sb, f"obs-{release}")
        assert f"(cherry picked from commit {second})" in message
        assert "+semver: patch" in message, (
            "the second source commit carries no +semver trailer, so the "
            "backport must add the default one")
        parent = f"obs-{release}^"
        parent_message = _commit_message(sb, parent)
        assert f"(cherry picked from commit {first})" in parent_message
        assert "+semver: feature" in parent_message
        assert sb.show(f"obs-{release}", "classes/feature-a.inc") \
            == b'A = "1"\nB = "2"\n'


def test_a_merged_pull_request_backports_every_commit_that_landed(tmp_path):
    """A merged pull request is backported as development holds it.

    ``gh`` names the pull request's head commits, and that list can lag behind
    the branch - after a force-push the resolution commit the author pushed is
    in development history but missing from the answer.  Selecting from
    development instead of from that list is what keeps the resolved content
    from silently dropping out of every release."""
    sb = Sandbox(tmp_path / "sb")
    merge, landed = sb.add_merged_pr(
        179, resolution=("classes/feature-a.inc",
                         b'A = "1"\nB = "2"\nC = "resolved"\n'),
        list_omits_last=True)
    first, second, resolution = landed
    short = first[:7]

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    assert [c["id"] for c in res.report["source"]["commits"]] == [
        first, second, resolution], (
        "the source is what landed on development, not the subset gh listed")

    branch = f"backport/{short}-scarthgap"
    ref = _observe(sb, branch)
    assert sb.show(ref, "classes/feature-a.inc") \
        == b'A = "1"\nB = "2"\nC = "resolved"\n', (
        "the conflict resolution is part of the change and must be backported")
    added = _commits(sb, "scarthgap", ref)
    assert len(added) == 3, f"every landed commit belongs on the branch: {added}"
    for oid in (first, second, resolution):
        assert f"(cherry picked from commit {oid})" in \
            " ".join(item["body"] for item in added)


def test_squash_merged_pull_request_resolves_to_its_merge_commit(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    merge, (first, second) = sb.add_merged_pr(179, squash=True)
    short = merge[:7]

    res = sb.run("run", "--source", "#179")
    assert res.returncode == 0, res.stderr
    assert res.report["status"] == "complete"
    remote = set(sb.remote_branches())
    for release in ("scarthgap", "wrynose", "blacksail"):
        assert f"backport/{short}-{release}" in remote
        sb._git("fetch", "-q", "origin",
                f"+refs/heads/backport/{short}-{release}:refs/tags/obs",
                cwd=sb.clone)
        assert f"(cherry picked from commit {merge})" in _commit_message(
            sb, "obs")
        assert sb.show("obs", "classes/feature-a.inc") == b'A = "1"\nB = "2"\n'


# --- sources that are not eligible --------------------------------------------


def test_change_not_on_development_history_stops_without_side_effects(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sb.add_dev_commit()
    sha = sb.add_feature_branch_commit()

    res = sb.run("run", "--source", sha)
    assert res.returncode == 2, res.stdout + res.stderr
    rep = res.report
    assert rep["status"] == "stopped"
    assert "development" in rep["reason"].lower()
    assert rep["targets"] == []
    assert set(sb.remote_branches()) == {
        "main", "scarthgap", "wrynose", "blacksail", "feature/unmerged"}
    assert sb.gh_calls() == []


def test_unmerged_pull_request_stops(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sb.add_unmerged_pr(5)

    res = sb.run("run", "--source", "#5")
    assert res.returncode == 2
    rep = res.report
    assert rep["status"] == "stopped"
    assert "not merged" in rep["reason"].lower() or "open" in rep["reason"].lower()
    assert not [b for b in sb.remote_branches() if b.startswith("backport/")]


# --- release discovery ---------------------------------------------------------


def test_unavailable_release_table_stops_without_a_stale_fallback(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()

    res = sb.run("run", "--source", sha,
                 release_table=sb.root / "missing-releases.html")
    assert res.returncode == 2
    rep = res.report
    assert rep["status"] == "stopped"
    assert rep["release_table"]["status"] == "unavailable"
    assert rep["release_table"]["source"] == str(sb.root / "missing-releases.html")
    assert set(sb.remote_branches()) == {
        "main", "scarthgap", "wrynose", "blacksail"}, (
        "a stale repository branch list must never substitute for live data")


def test_uninterpretable_release_table_stops(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    junk = sb.root / "junk.html"
    junk.write_text(
        "<html><table><tr><th>Codename</th><th>Status</th></tr>"
        "<tr><td>Teapot</td><td>Perpetual Beta</td></tr></table></html>")

    res = sb.run("run", "--source", sha, release_table=junk)
    assert res.returncode == 2
    assert res.report["status"] == "stopped"
    assert res.report["release_table"]["status"] == "unparseable"

    empty = sb.root / "empty.html"
    empty.write_text("<html><body>no table here</body></html>")
    res = sb.run("run", "--source", sha, release_table=empty)
    assert res.returncode == 2
    assert res.report["release_table"]["status"] == "unparseable"
    assert not [b for b in sb.remote_branches() if b.startswith("backport/")]


def test_markdown_release_table_drives_the_same_selection(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    table = sb.write_release_table(fmt="markdown")
    sha = sb.add_dev_commit()

    res = sb.run("run", "--source", sha, release_table=table)
    assert res.returncode == 0, res.stderr
    assert res.report["release_table"]["status"] == "ok"
    assert {t["release"] for t in res.report["targets"]} == {
        "scarthgap", "wrynose", "blacksail"}


def test_missing_release_branch_is_reported_never_replaced_by_stale_local_data(
        tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    # a stale local branch for a series the remote does not have
    sb._git("branch", "dunfell", sb.rev_parse("main"), cwd=sb.clone)
    table = sb.write_release_table(rows=[*RELEASE_ROWS,
                                         ("Dunfell", "3.1", "LTS until Jul. 2026")])

    res = sb.run("run", "--source", sha, release_table=table)
    rep = res.report
    assert rep["status"] == "incomplete"
    assert res.returncode == 1
    missing = {m["release"]: m["reason"] for m in rep["missing"]}
    assert "dunfell" in missing
    assert "dunfell" not in {t["release"] for t in rep["targets"] if
                             t.get("push", {}).get("attempted")}
    remote = set(sb.remote_branches())
    assert not any(b.startswith(f"backport/{short}-dunfell") for b in remote), (
        "the stale local branch must never become a backport base")
    assert f"backport/{short}-scarthgap" in remote, (
        "other releases proceed independently")


# --- protected existing work ----------------------------------------------------


def test_existing_branches_worktrees_and_dirty_changes_survive(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    # someone else's work: a second worktree with its own branch and commit
    other = sb.root / "other-work"
    sb._git("worktree", "add", "-q", str(other), "-b", "notes", "main",
            cwd=sb.clone)
    sb._commit(other, "notes.md", b"# someone is working here\n",
               "Add notes")
    notes_tip = sb.rev_parse("notes", cwd=sb.clone)
    # uncommitted changes in the primary checkout
    (sb.clone / "classes" / "extra-components.inc").write_text(
        'OPTIONAL_COMPONENTS ??= "uncommitted"\n')

    res = sb.run("run", "--source", sha)
    assert res.returncode == 0, res.stderr
    assert (other / "notes.md").read_bytes() == b"# someone is working here\n"
    assert sb.rev_parse("notes", cwd=sb.clone) == notes_tip
    assert (sb.clone / "classes" / "extra-components.inc").read_text() == (
        'OPTIONAL_COMPONENTS ??= "uncommitted"\n'), (
        "the run must not stash, check out over, or discard dirty files")


def test_existing_backport_branch_is_protected_not_overwritten(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    clash = f"backport/{short}-scarthgap"
    sb._git("branch", clash, "main", cwd=sb.clone)
    protected = sb.rev_parse(clash, cwd=sb.clone)

    res = sb.run("run", "--source", sha)
    assert res.returncode == 1
    rep = res.report
    assert rep["status"] == "incomplete"
    scarthgap = next(t for t in rep["targets"] if t["release"] == "scarthgap")
    assert scarthgap["push"]["result"] == "not-attempted"
    assert scarthgap["pull_request"]["result"] == "not-attempted"
    assert "exist" in scarthgap["reason"].lower()
    assert sb.rev_parse(clash, cwd=sb.clone) == protected
    remote = set(sb.remote_branches())
    assert f"backport/{short}-wrynose" in remote, "other targets proceed"
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert all(c[c.index("--head") + 1] != clash for c in created), (
        "the protected branch must not be published under any name")


# --- renderer parity (ADR-0014) ---------------------------------------------------


def test_renderer_divergence_is_incomplete_and_never_published(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sb.diverge_renderer_on("scarthgap")
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("run", "--source", sha)
    assert res.returncode == 1
    rep = res.report
    assert rep["status"] == "incomplete"
    scarthgap = next(t for t in rep["targets"] if t["release"] == "scarthgap")
    assert scarthgap["renderer"]["identical"] is False
    assert scarthgap["renderer"]["blob"] != scarthgap["renderer"]["expected"]
    assert "renderer" in scarthgap["reason"].lower()
    assert scarthgap["push"]["result"] == "not-attempted"
    assert scarthgap["pull_request"]["result"] == "not-attempted"
    remote = set(sb.remote_branches())
    assert f"backport/{short}-scarthgap" not in remote, (
        "a renderer-divergent branch must never be published")
    assert f"backport/{short}-wrynose" in remote, "other targets proceed"
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert all(c[c.index("--base") + 1] != "scarthgap" for c in created), (
        "no PR may be opened for a branch that was never published")


# --- checks are honest -------------------------------------------------------------


def test_failing_checks_are_not_published(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()

    res = sb.run("run", "--source", sha,
                 check_command="echo boom-output && false")
    assert res.returncode == 1
    rep = res.report
    assert rep["status"] == "incomplete"
    for target in rep["targets"]:
        checks = {c["name"]: c for c in target["checks"]}
        assert checks["repository-checks"]["result"] == "failed"
        assert "boom-output" in checks["repository-checks"]["detail"]
        assert target["push"]["result"] == "not-attempted"
        assert target["pull_request"]["result"] == "not-attempted"
    assert not [b for b in sb.remote_branches() if b.startswith("backport/")]
    assert not [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]


# --- permission handling -------------------------------------------------------------


def test_permission_denied_push_keeps_local_work_and_other_targets(tmp_path):
    sb = Sandbox(tmp_path / "sandbox with spaces")
    sha = sb.add_dev_commit()
    short = sha[:7]
    sb.deny_push_to_matching("refs/heads/backport/*-scarthgap")

    res = sb.run("run", "--source", sha)
    rep = res.report
    # non-fatal: the run continues, reports the denial, and never crashes
    scarthgap = next(t for t in rep["targets"] if t["release"] == "scarthgap")
    assert scarthgap["push"]["attempted"] is True
    assert scarthgap["push"]["result"] == "permission-denied"
    assert "denied" in scarthgap["push"]["detail"].lower()
    assert scarthgap["pull_request"]["attempted"] is False
    assert scarthgap["pull_request"]["result"] == "not-attempted"
    # local work preserved
    branch = f"backport/{short}-scarthgap"
    assert branch in [
        line for line in sb._git("branch", "--format=%(refname:short)",
                                 cwd=sb.clone).stdout.splitlines()]
    message = _commit_message(sb, branch, cwd=sb.clone)
    assert f"(cherry picked from commit {sha})" in message
    # the other targets completed and were PR'd
    remote = set(sb.remote_branches())
    wrynose = next(t for t in rep["targets"] if t["release"] == "wrynose")
    assert wrynose["push"]["result"] == "pushed"
    assert f"backport/{short}-wrynose" in remote
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert all(c[c.index("--base") + 1] != "scarthgap" for c in created)

    # The command works outside the checkout, even if the local branch moves.
    command = scarthgap["push"]["manual_command"]
    (sb.upstream / "hooks" / "pre-receive").unlink()
    sb._asserted(sb._git("update-ref", f"refs/heads/{branch}", sha, cwd=sb.clone))
    manual = sb._run(["sh", "-c", command], cwd=sb.root)
    assert manual.returncode == 0, manual.stderr
    assert sb.remote_head(branch) == scarthgap["commit"]


def test_manual_push_refuses_to_advance_an_existing_remote_branch(tmp_path):
    sb = Sandbox(tmp_path / "sandbox with spaces", releases=("scarthgap",))
    sha = sb.add_dev_commit()
    branch = f"backport/{sha[:7]}-scarthgap"
    sb.deny_push_to_matching(f"refs/heads/{branch}")
    result = sb.run("run", "--source", sha, "--target", "scarthgap")
    target = result.report["targets"][0]
    assert target["push"]["result"] == "permission-denied"

    (sb.upstream / "hooks" / "pre-receive").unlink()
    existing = sb.rev_parse("main")
    sb._asserted(sb._git("push", "origin", f"{existing}:refs/heads/{branch}",
                         cwd=sb.clone))
    manual = sb._run(["sh", "-c", target["push"]["manual_command"]], cwd=sb.root)
    assert manual.returncode != 0
    assert sb.remote_head(branch) == existing


# --- the phases compose, and publishing publishes what was verified ----------------


def test_verify_and_publish_continue_the_branch_prepare_prepared(tmp_path):
    """The documented ``prepare`` -> ``verify`` -> ``publish`` sequence.

    Each phase re-runs the ones before it, so a second run of ``prepare`` must
    recognise the branch it built for this very source and release and keep
    working on it - not refuse it as a collision, and not stack a second copy
    of the same cherry-pick onto it."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    branch = f"backport/{short}-scarthgap"

    prepared = sb.run("prepare", "--source", sha, "--target", "scarthgap")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    prepared_commit = prepared.report["targets"][0]["commit"]
    assert prepared.report["targets"][0]["push"]["result"] == "not-attempted"

    res = sb.run("publish", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    assert res.report["status"] == "complete", res.report["reason"]
    target = res.report["targets"][0]
    assert target["commit"] == prepared_commit, (
        "publishing republishes the prepared commit, not a duplicate")
    assert target["push"]["result"] == "pushed"
    assert target["pull_request"]["result"] == "created"
    assert branch in set(sb.remote_branches())

    sb._git("fetch", "-q", "origin",
            f"+refs/heads/{branch}:refs/tags/obs-work", cwd=sb.clone)
    added = sb.commits_on("scarthgap", "refs/tags/obs-work")
    assert len(added) == 1, (
        f"the branch must hold the change exactly once: {added}")
    assert f"(cherry picked from commit {sha})" in added[0]["body"]
    assert sb.show("refs/tags/obs-work", RENDERER) == RENDERER_CONTENT
    assert sb.remote_head(branch) == prepared_commit, (
        "the published ref is the verified commit itself")


def test_publish_never_advances_a_branch_the_remote_already_has(tmp_path):
    """A backport branch name that already exists remotely is someone's work.

    The engine may not move it: publishing means creating the ref, and if it
    is taken, the run says so and publishes nothing - whatever the local branch
    looks like by then."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    branch = f"backport/{short}-scarthgap"
    # someone else's branch under the same name, containing other work
    sb._git("push", "-q", "origin",
            f"{sb.rev_parse('main')}:refs/heads/{branch}", cwd=sb.clone)
    taken = sb.remote_head(branch)

    res = sb.run("run", "--source", sha)
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    target = next(t for t in res.report["targets"]
                  if t["release"] == "scarthgap")
    assert target["push"]["result"] == "failed"
    assert taken in target["push"]["detail"], (
        "the report must name the remote commit that is already there")
    assert target["pull_request"]["attempted"] is False
    assert sb.remote_head(branch) == taken, (
        "the existing remote branch must not move by one commit")
    assert all(c[c.index("--head") + 1] != branch
               for c in sb.gh_calls() if c[:2] == ["pr", "create"])
    for release in ("wrynose", "blacksail"):
        assert f"backport/{short}-{release}" in set(sb.remote_branches()), (
            "the other releases keep going")


def test_the_branch_is_cut_from_the_fetched_tip_not_the_advertisement(tmp_path):
    """A release branch that moves mid-run is backported from what was fetched.

    ``ls-remote`` is one list at the start; the release tip that matters is the
    ref the run's own fetch wrote.  Cutting from the earlier advertisement would
    base the backport on a commit the branch no longer holds and measure
    renderer parity and release-local content against it."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    # a newer scarthgap tip, ready to appear on the remote while the run reads
    # its release table - after probe listed the remote, before it fetched
    worktree = sb.root / "other-maintainer"
    sb._git("worktree", "add", "-q", "--detach", str(worktree),
            sb.rev_parse("scarthgap"), cwd=sb.clone)
    newer = sb._commit(worktree, "NEWS.md", b"# newer upstream work\n",
                       "news: Note the newer release work")
    sb._git("worktree", "remove", "--force", str(worktree), cwd=sb.clone)

    fifo = sb.table_that_moves_the_remote("scarthgap", newer)
    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 release_table=fifo)
    assert res.returncode == 0, (res.report, res.stderr)
    assert sb.remote_head("scarthgap") == newer, (
        "the scenario's remote really did move during the run")
    branch = f"backport/{short}-scarthgap"
    assert sb.remote_head(branch) == res.report["targets"][0]["commit"]
    sb._git("fetch", "-q", "origin", f"+refs/heads/{branch}:refs/tags/obs-tip",
            cwd=sb.clone)
    assert sb._git("merge-base", "--is-ancestor", newer, "refs/tags/obs-tip",
                   cwd=sb.clone).returncode == 0, (
        "the branch must descend from the fetched tip, not the old one")
    assert sb.show("refs/tags/obs-tip", "NEWS.md") == b"# newer upstream work\n"
    assert sb.show("refs/tags/obs-tip", ADAPTER).startswith(
        b"# scarthgap release configuration\n")


def test_the_maintained_remote_is_chosen_and_reported(tmp_path):
    """``origin`` is not the maintained repository just because it is called that.

    In a fork layout the shared release branches live elsewhere, so the engine
    names the remote it decided on and how, and an explicit ``--remote`` wins -
    without ever touching the remote configuration."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    # origin is now this maintainer's fork; the shared repository is upstream
    fork = sb.root / "fork.git"
    sb._git("init", "--bare", "-b", "main", str(fork))
    sb._git("push", "-q", str(fork), "+refs/heads/main:refs/heads/main",
            cwd=sb.clone)
    sb._git("remote", "rename", "origin", "fork", cwd=sb.clone)
    sb._git("remote", "set-url", "fork", str(fork), cwd=sb.clone)
    sb._git("remote", "add", "upstream", str(sb.upstream), cwd=sb.clone)
    remotes_before = sb._git("remote", "-v", cwd=sb.clone).stdout

    res = sb.run("run", "--source", sha)
    assert res.returncode == 0, (res.report, res.stderr)
    assert res.report["remote"]["name"] == "upstream", res.report["remote"]
    assert str(sb.upstream) in res.report["remote"]["url"]
    assert res.report["remote"]["resolution"]
    for release in ("scarthgap", "wrynose", "blacksail"):
        assert f"backport/{short}-{release}" in set(sb.remote_branches()), (
            "the maintained remote is where a backport branch belongs")
    assert sb._git("ls-remote", "--heads", str(fork)).stdout.count(
        "refs/heads/") == 1, "the fork must not receive the backport branches"
    assert all(c[c.index("--repo") + 1] != "fork" for c in sb.gh_calls()
               if c[:2] == ["pr", "create"])
    assert sb._git("remote", "-v", cwd=sb.clone).stdout == remotes_before, (
        "remote configuration is never changed")

    # an explicit remote wins over the choice, whatever it points at
    named = sb.run("run", "--source", sha, extra_env={"META_CX_REMOTE": "fork"})
    assert named.report["remote"]["name"] == "fork", named.report["remote"]
    assert "META_CX_REMOTE" in named.report["remote"]["resolution"]
    assert named.returncode == 1, (named.report, named.stderr)
    assert {m["release"] for m in named.report["missing"]} == {
        "scarthgap", "wrynose", "blacksail"}, (
        "a remote without release branches reports them missing and never "
        "creates them")
    assert not any(branch.endswith("-scarthgap")
                   for branch in _remote_branches(fork, sb))
    assert sb._git("remote", "-v", cwd=sb.clone).stdout == remotes_before, (
        "naming a remote never means configuring one")


def test_a_malformed_current_table_is_not_repaired_from_the_history(tmp_path):
    """A broken current table stops the run; the history table is not a substitute.

    Merging every table on the page lets a corrupted current section "survive"
    through the previous one: the report then reads healthy while every release
    it knows is end-of-life, so nothing would be backported at all."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    broken = sb.root / "broken-current.html"
    broken.write_text(
        "<html><body>"
        '<h2 id="current">Current Release Series</h2>'
        "<table><tr><th>Codename</th><th>Series Version</th>"
        "<th>Status</th></tr>"
        "<tr><td>Blacksail</td><td>6.1</td><td>TBA</td></tr>"
        "<tr><td>Wrynose</td><td>6.0</td><td></td></tr></table>"
        "<h2>Previous Release Series</h2><table>"
        "<tr><th>Codename</th><th>Series Version</th><th>Status</th></tr>"
        "<tr><td>Scarthgap</td><td>5.0</td><td>LTS until Apr. 2028</td></tr>"
        "<tr><td>Whinlatter</td><td>5.1</td><td>EOL in May 2025</td></tr>"
        "</table></body></html>\n")

    res = sb.run("run", "--source", sha, release_table=broken)
    assert res.returncode == 2, (res.report, res.stderr)
    assert res.report["status"] == "stopped"
    assert res.report["release_table"]["status"] == "unparseable"
    assert res.report["targets"] == [], (
        "releases from the history table may not become targets")
    assert not [b for b in sb.remote_branches() if b.startswith("backport/")]

    # the same page with a readable current table is read normally, and the
    # previous-series rows on it are still not targets
    good = sb.write_release_table()
    ok = sb.run("targets", release_table=good)
    assert ok.returncode == 0, ok.stderr
    assert "mickledore" not in {r["release"]
                                for r in ok.report["release_table"]["series"]}, (
        "the Previous Release Series table never feeds the current rows")
    requested = sb.run("targets", "--target", "mickledore")
    excluded = {e["release"]: e["reason"]
                for e in requested.report["excluded"]}
    assert "mickledore" in excluded and "--include-eol" in \
        excluded["mickledore"], (
        "a previous-section series named bare is excluded with the flag "
        "that would request it, not invented or missed")
    assert requested.report["missing"] == []


def test_an_acceptance_command_reports_its_real_result(tmp_path):
    """Acceptance builds are only ``not-run`` when nothing ran them.

    A caller that supplies a command that runs them must get the real outcome,
    and a failing acceptance build blocks publishing like any failed check."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]

    ok = sb.root / "acceptance-ok"
    ok.mkdir()
    (ok / "test_kas_build.py").write_text("def test_build():\n    assert True\n")
    command = f"python3 -m pytest -q -p no:cacheprovider {ok}"
    passed = sb.run("run", "--source", sha, "--target", "scarthgap",
                    acceptance_command=command)
    assert passed.returncode == 0, (passed.report, passed.stderr)
    checks = {c["name"]: c
              for c in passed.report["targets"][0]["checks"]}
    assert checks["yocto-acceptance-build"]["result"] == "passed"
    assert checks["yocto-acceptance-build"]["command"] == command
    assert checks["yocto-acceptance-build"]["executed"] == 1, (
        "passed means the seam showed executed tests, not just exit 0")

    failed = sb.run("run", "--source", sha, "--target", "wrynose",
                    acceptance_command="false")
    assert failed.returncode == 1, (failed.report, failed.stderr)
    target = failed.report["targets"][0]
    checks = {c["name"]: c for c in target["checks"]}
    assert checks["yocto-acceptance-build"]["result"] == "failed"
    assert target["push"]["result"] == "not-attempted", (
        "a branch whose acceptance build failed is never published")
    assert f"backport/{short}-wrynose" not in set(sb.remote_branches()), (
        "the branch stays local while its acceptance build is broken")


def test_a_backport_records_the_pull_request_and_the_source_semver_kind(tmp_path):
    """Provenance says where the change came from and what kind of change it is.

    The pull request the change was reviewed in belongs in the commit, and the
    ``+semver:`` trailer must reflect what the source did: adding files is new
    capability, editing what already exists is a fix - and when the source says
    nothing, the report says how the value was chosen."""
    sb = Sandbox(tmp_path / "sb")
    merge, (first, second) = sb.add_merged_pr(179)
    short = first[:7]

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    target = res.report["targets"][0]
    pr_url = "https://github.com/iris-GmbH/meta-cyclonedx/pull/179"
    ref = _observe(sb, target["branch"])
    bodies = [item["body"] for item in _commits(sb, "scarthgap", ref)]
    assert all(f"Backport-of: {pr_url}" in body for body in bodies), (
        f"the pull request must be named in every commit: {bodies}")

    kinds = {item["source"]: item for item in target["provenance"]}
    assert kinds[first]["semver"] == "feature", (
        "the commit that adds the file is new capability")
    assert kinds[second]["semver"] == "patch", (
        "the source commit that edits an existing file is a patch")
    assert "derived" in kinds[second]["semver-derivation"] or \
        "mirrored" in kinds[second]["semver-derivation"]


# --- reuse recognises this run's work, exactly (R1) ------------------------------------


def test_a_reused_branch_with_an_unrelated_commit_is_refused(tmp_path):
    """Reuse sees the *shape* of the prepared work, not just its ancestry.

    A branch that carries this change's cherry-picks *plus* a commit nobody
    asked for is not this run's prepared work - continuing onto it would
    publish the extra commit under this run's verification."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    branch = f"backport/{short}-scarthgap"
    prepared = sb.run("prepare", "--source", sha, "--target", "scarthgap")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    sb._git("worktree", "remove", "--force",
            str(sb.clone / ".backport" / f"{short}-scarthgap"), cwd=sb.clone)
    intruder = sb.root / "intruder"
    sb._git("worktree", "add", "-q", str(intruder), branch, cwd=sb.clone)
    sb._commit(intruder, "EXPERIMENT.md", b"# someone's experiment\n",
               "experiments: work of its own")
    sb._git("worktree", "remove", "--force", str(intruder), cwd=sb.clone)

    res = sb.run("publish", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    target = res.report["targets"][0]
    assert target["push"]["result"] == "not-attempted"
    assert target["pull_request"]["result"] == "not-attempted"
    assert branch not in set(sb.remote_branches()), (
        "a branch carrying commits this run never prepared is never published")
    assert not [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]


def test_a_worktree_on_another_branch_at_the_same_oid_is_not_ours(tmp_path):
    """OID equality is not identity.

    A worktree checked out on somebody else's branch at the very same commit
    is their work in progress; committing onto it would land this run's work
    on their branch."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    prepared = sb.run("prepare", "--source", sha, "--target", "scarthgap")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    commit = prepared.report["targets"][0]["commit"]
    worktree = sb.clone / ".backport" / f"{short}-scarthgap"
    sb._git("checkout", "-qb", "colleague-experiment", commit, cwd=worktree)

    res = sb.run("publish", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    target = res.report["targets"][0]
    assert "worktree" in target["reason"].lower()
    assert target["push"]["result"] == "not-attempted"
    assert f"backport/{short}-scarthgap" not in set(sb.remote_branches())
    assert sb._git("symbolic-ref", "--short", "HEAD",
                   cwd=worktree).stdout.strip() == "colleague-experiment", (
        "the other checkout is left on its own branch, untouched")
    assert sb.rev_parse("colleague-experiment", cwd=sb.clone) == commit


def test_bare_picks_from_an_interrupted_run_are_not_this_runs_work(tmp_path):
    """A branch no run recorded is not finished off and published.

    The run that made it died between the cherry-pick and the provenance
    amend, so nothing recorded the branch as prepared work.  Round 5 deleted
    the recognition of those picks by content: work whose provenance is
    missing is exactly the work a run cannot say anything about, so it is
    refused and kept, not restamped and published."""
    sb = Sandbox(tmp_path / "sb")
    # a source without its own +semver: trailer - the kind must be derived
    sha = sb.add_dev_commit(trailers=())
    short = sha[:7]
    branch = f"backport/{short}-scarthgap"
    worktree = sb.clone / ".backport" / f"{short}-scarthgap"
    worktree.parent.mkdir(exist_ok=True)
    added = sb._git("worktree", "add", "-q", "-b", branch, str(worktree),
                    sb.rev_parse("scarthgap"), cwd=sb.clone)
    assert added.returncode == 0, added.stderr
    picked = sb._git("cherry-pick", "-x", sha, cwd=worktree)
    assert picked.returncode == 0, picked.stderr  # no provenance amend

    res = sb.run("run", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    target = res.report["targets"][0]
    assert "not this run" in target["reason"]
    assert target["push"]["result"] == "not-attempted"
    assert branch not in set(sb.remote_branches()), (
        "an unrecorded branch is never published, however tidy its picks look")
    assert sb.rev_parse(branch, cwd=sb.clone) == sb.rev_parse(
        "HEAD", cwd=worktree), "the existing branch is left exactly as found"


# --- publication is an atomic create (R2) -------------------------------------------


def test_a_lease_push_creates_or_refuses_and_never_moves(tmp_path):
    """The publication mechanism pinned at the git level: a lease on an
    expected-absent ref creates the branch or comes back refused; it can
    never move a ref that appeared in between."""
    sb = Sandbox(tmp_path / "sb")
    main = sb.rev_parse("main")
    push_args = ["push", "--porcelain",
                 "--force-with-lease=refs/heads/lease-probe:",
                 str(sb.upstream)]
    first = sb._git(*push_args, f"{main}:refs/heads/lease-probe",
                    cwd=sb.clone)
    assert first.returncode == 0 and "[new branch]" in first.stdout
    second = sb._git(*push_args,
                     f"{sb.rev_parse('scarthgap')}:refs/heads/lease-probe",
                     cwd=sb.clone)
    assert second.returncode != 0
    assert "stale info" in second.stdout + second.stderr
    assert sb.remote_head("lease-probe") == main, (
        "the ref that appeared in between stands exactly where it was")


def test_publication_refuses_a_branch_created_on_the_remote_mid_run(tmp_path):
    """The lookup and the push are two moments; the ref may move between them.

    A run that checked, then found the name taken anyway, must refuse - the
    create-only rule cannot rest on a lookup that already went stale."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    branch = f"backport/{short}-scarthgap"
    other = sb.root / "other-hand"
    sb._git("worktree", "add", "-q", "--detach", str(other),
            sb.rev_parse("main"), cwd=sb.clone)
    theirs = sb._commit(other, "HANDOFF.md", b"# someone else pushed this\n",
                        "notes: work of another hand")
    sb._git("worktree", "remove", "--force", str(other), cwd=sb.clone)
    # their branch appears the moment this run reads its release table: after
    # probe listed the remote, long before publishing
    table = sb.table_that_moves_the_remote(branch, theirs,
                                           name="taken-mid-run.fifo")

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 release_table=table)
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    target = res.report["targets"][0]
    assert target["push"]["result"] == "failed"
    assert theirs in target["push"]["detail"], (
        "the refusal names the remote commit that is there now")
    assert sb.remote_head(branch) == theirs, (
        "the branch that appeared mid-run never moves")
    assert target["pull_request"]["attempted"] is False
    assert all(c[c.index("--head") + 1] != branch
               for c in sb.gh_calls() if c[:2] == ["pr", "create"])


# --- every line that landed lands (R6) -----------------------------------------------


def test_a_conflict_resolution_only_the_merge_commit_carries_is_landed(tmp_path):
    """Content that exists only in the merge commit is part of the change.

    Picking the branch commits alone would silently drop it into every
    release; the merge commit's own combined diff is what shows it, and the
    backport carries the whole landed change with its provenance."""
    sb = Sandbox(tmp_path / "sb")
    merge, landed = sb.add_merged_pr(
        179, merge_resolution=("classes/merged-resolution.inc",
                               b'RESOLVED = "only in the merge commit"\n'))
    first, second = landed
    # the merge commit stands for the landed change, so that is what the
    # branch is named after - as for any squash-merged pull request
    short = merge[:7]

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    assert [c["id"] for c in res.report["source"]["commits"]] == [merge], (
        "the landed change with a resolution of its own is the merge commit")
    ref = _observe(sb, f"backport/{short}-scarthgap")
    assert sb.show(ref, "classes/feature-a.inc") == b'A = "1"\nB = "2"\n', (
        "the change itself lands as before")
    assert sb.show(ref, "classes/merged-resolution.inc") == \
        b'RESOLVED = "only in the merge commit"\n', (
        "the resolution that exists nowhere else must not drop out")
    added = _commits(sb, "scarthgap", ref)
    assert len(added) == 1, added
    assert f"(cherry picked from commit {merge})" in added[0]["body"]


# --- checks report what executed (R8) ---------------------------------------------


def test_acceptance_counts_are_read_from_the_output_not_the_exit_status(
        tmp_path):
    """A suite that skipped everything did not check anything.

    Exit status alone would call it ``passed``; the report reads the executed
    counts out of the command's own output, says ``not-run`` with the reason,
    and a command given for the acceptance build that ran nothing does not
    license publishing."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    quiet = sb.root / "acceptance-quiet"
    quiet.mkdir()
    (quiet / "test_kas_build.py").write_text(
        "import pytest\n\n"
        "pytest.skip('kas workspace and runners unavailable', "
        "allow_module_level=True)\n")

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 acceptance_command=f"python3 -m pytest -q "
                                    f"-p no:cacheprovider {quiet}")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    target = res.report["targets"][0]
    checks = {c["name"]: c for c in target["checks"]}
    acceptance = checks["yocto-acceptance-build"]
    assert acceptance["result"] == "not-run"
    assert acceptance["executed"] == 0 and acceptance["skipped"] == 1
    assert acceptance["detail"], "not-run needs a stated reason"
    assert target["push"]["result"] == "not-attempted", (
        "an acceptance seam that ran nothing never publishes")
    assert f"backport/{short}-scarthgap" not in set(sb.remote_branches())

    loud = sb.root / "acceptance-loud"
    loud.mkdir()
    (loud / "test_kas_build.py").write_text("def test_build():\n    assert True\n")
    res = sb.run("run", "--source", sha, "--target", "wrynose",
                 acceptance_command=f"python3 -m pytest -q "
                                    f"-p no:cacheprovider {loud}")
    assert res.returncode == 0, (res.report, res.stderr)
    checks = {c["name"]: c for c in res.report["targets"][0]["checks"]}
    assert checks["yocto-acceptance-build"]["result"] == "passed"
    assert checks["yocto-acceptance-build"]["executed"] == 1


# --- sandbox isolation ---------------------------------------------------------------


def test_a_scenario_ignores_the_developers_backport_and_git_environment(
        tmp_path, monkeypatch):
    """Inherited configuration may not reach into a sandbox scenario.

    A developer shell can export ``META_CX_*`` seams or point git at another
    repository; if those survived into the child processes, a green test could
    mean "ran against the developer's repository" instead of "ran against the
    scenario"."""
    decoy_repo = tmp_path / "decoy-repo"
    decoy_repo.mkdir()
    decoy_table = tmp_path / "decoy-releases.html"
    decoy_table.write_text("<html><body>not a release table</body></html>\n")
    decoy_facts = tmp_path / "decoy-facts.json"
    decoy_facts.write_text(json.dumps({"releases": {
        release: {"missing": [{"name": "CX_ENV_LEAK_PROBE"}]}
        for release in ("scarthgap", "wrynose", "blacksail")}}) + "\n")
    monkeypatch.setitem(os.environ, "META_CX_REPO", str(decoy_repo))
    monkeypatch.setitem(os.environ, "META_CX_RELEASE_TABLE", str(decoy_table))
    monkeypatch.setitem(os.environ, "META_CX_LAYER_FACTS", str(decoy_facts))
    monkeypatch.setitem(os.environ, "META_CX_CHECK_COMMAND", "false")
    monkeypatch.setitem(os.environ, "GIT_AUTHOR_NAME", "Ambient Intruder")
    monkeypatch.setitem(os.environ, "GIT_AUTHOR_EMAIL", "intruder@invalid")
    monkeypatch.setitem(os.environ, "GIT_AUTHOR_DATE", "1999-01-01T00:00:00 +0000")

    sb = Sandbox(tmp_path / "sb")
    leaked = {key: value for key, value in sb.env.items()
              if key.startswith("META_CX_")}
    assert not leaked, f"META_CX_* seams leaked into the sandbox: {leaked}"
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export probed components",
        path="classes/leak-probe.inc",
        content=b'PROBED = "${CX_ENV_LEAK_PROBE}"\n')

    res = sb.run("run", "--source", sha)
    assert res.returncode == 0, (res.report, res.stderr)
    assert res.report["status"] == "complete", (
        "an ambient facts file cannot be allowed to invent an obstacle")
    for target in res.report["targets"]:
        assert target["assessment"] is None
        assert target["checks"][0]["result"] == "passed", (
            "an ambient check command cannot be what a scenario checks with")

    # the sandbox's own git plumbing runs in its own repository and identity
    assert res.report["source"]["commits"][0]["id"] == sha
    assert sb._git("rev-parse", "--show-toplevel",
                   cwd=sb.clone).stdout.strip() == str(sb.clone)
    author = sb._git("log", "-1", "--format=%an <%ae> %ad", sha,
                     cwd=sb.clone).stdout.strip()
    assert author.startswith("Backport Tester <backport-tester@example.invalid>"), (
        f"the scenario committed with ambient authorship: {author}")


def test_the_canonical_repository_wins_over_whatever_origin_is(tmp_path):
    """The choice of remote is a rule, not a guess at a name.

    The order - an explicit remote, the canonical repository, ``upstream``,
    ``origin``, anything - is what keeps a fork layout from publishing into the
    fork, so it is asserted directly over the URL set the clone presents."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("backport_engine", ENGINE)
    engine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(engine)
    canonical = "https://github.com/iris-GmbH/meta-cyclonedx.git"

    def chosen(urls, wanted=None):
        return engine.choose_remote(urls, wanted)[0]

    assert chosen({"origin": canonical,
                   "fork": "git@github.com:someone-else/meta-cyclonedx.git"}) \
        == "origin"
    assert chosen({"origin": "git@github.com:me/meta-cyclonedx.git",
                   "upstream": canonical}) == "upstream"
    # the canonical URL wins by what it points at, whatever the remote is named
    named = engine.choose_remote({"a-fork": "git@github.com:me/meta-cyclonedx.git",
                                 "team-mirror": canonical})
    assert named[0] == "team-mirror", named
    assert "canonical" in named[1]
    assert chosen({"origin": "git@github.com:me/meta-cyclonedx.git",
                   "team": "git@example.invalid/other/layer.git"}) == "origin"
    # with no canonical url and no conventional name, the only GitHub-style
    # remote of this layer is the last thing left to try
    assert chosen({"mine-fork": "git@github.com:me/meta-cyclonedx.git",
                   "team": "git@example.invalid/other/layer.git"}) == "mine-fork"
    # an explicit name wins over the rule, and an unconfigured one is refused
    assert chosen({"origin": canonical, "fork": "git@github.com:me/x.git",
                   "mine-fork": "git@github.com:me/meta-cyclonedx.git"},
                  wanted="fork") == "fork"
    assert chosen({"origin": canonical}, wanted="nosuch") is None


def _remote_branches(url, sb):
    proc = sb._git("ls-remote", "--heads", str(url))
    assert proc.returncode == 0, proc.stderr
    return [line.split("\t", 1)[1] for line in proc.stdout.splitlines()
            if "\t" in line]


def _observe(sb, branch):
    return sb.observe(branch)


def _commits(sb, release, ref):
    return sb.commits_on(release, ref)


def _commit_message(sb, rev, cwd=None):
    import subprocess
    proc = subprocess.run(
        ["git", "-C", str(cwd or sb.clone), "log", "-1", "--format=%B", rev],
        capture_output=True, text=True, env=sb.env)
    assert proc.returncode == 0, f"{rev}: {proc.stderr}"
    return proc.stdout


def test_permission_denied_pull_request_is_reported_not_fatal(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    from backport_sandbox import install_fake_gh
    install_fake_gh(sb, mode="pr-denied")

    res = sb.run("run", "--source", sha)
    rep = res.report
    for target in rep["targets"]:
        assert target["push"]["result"] == "pushed"
        assert target["pull_request"]["attempted"] is True
        assert target["pull_request"]["result"] == "permission-denied"
        assert "403" in target["pull_request"]["detail"]
    for release in ("scarthgap", "wrynose", "blacksail"):
        assert f"backport/{short}-{release}" in set(sb.remote_branches())


# --- round 3: identity, net results, landed ranges, evidence (R1/R6/R8) ----------


def test_a_reused_branch_is_matched_by_content_not_by_commit_subjects(tmp_path):
    """Subject lines are claims, not identity.

    An extra commit that merely carries the adaptation commit's subject -
    while its content is neither the declared adaptation nor this run's
    renderer sync - is not this run's prepared work; reusing the branch
    would publish a commit this run never prepared or verified."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    branch = f"backport/{short}-scarthgap"
    prepared = sb.run("prepare", "--source", sha, "--target", "scarthgap")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    sb._git("worktree", "remove", "--force",
            str(sb.clone / ".backport" / f"{short}-scarthgap"), cwd=sb.clone)
    extra = sb.root / "wordsmith"
    sb._git("worktree", "add", "-q", str(extra), branch, cwd=sb.clone)
    sb._commit(extra, ADAPTER,
               sb.show(sb.rev_parse("HEAD"), ADAPTER) + b"# extra work\n",
               "cyclonedx-export: Adapt the backported change for scarthgap")
    sb._git("worktree", "remove", "--force", str(extra), cwd=sb.clone)

    res = sb.run("publish", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    target = res.report["targets"][0]
    assert target["push"]["result"] == "not-attempted"
    assert branch not in set(sb.remote_branches()), (
        "a commit that only claims the adaptation's subject is never this "
        "run's prepared work")


def test_a_merge_that_kept_one_parent_file_still_lands_whole(tmp_path):
    """A merge whose net result differs from its branch's cumulative diff
    contributes, and its net content is what lands: the branch commits are
    provenance for that one commit, never picks replayed underneath it -
    replaying them put the branch's edit to a file the merge had kept whole
    from development back onto the release branch."""
    import json
    sb = Sandbox(tmp_path / "sb")
    base = sb._commit(sb.clone, "classes/contested.inc", b'C = "base"\n',
                      "cyclonedx-export: Add the contested class")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    # the contested file exists on the release too - it is old shared
    # content, and the merge below resolves the conflict it produces by
    # keeping main's whole version of it
    seed = sb.root / "seed-scarthgap"
    sb._git("worktree", "add", "-q", str(seed), "scarthgap", cwd=sb.clone)
    assert sb._git("cherry-pick", "-x", base,
                   cwd=seed).returncode == 0
    sb._git("push", "-q", "origin", "scarthgap", cwd=seed)
    sb._git("worktree", "remove", "--force", str(seed), cwd=sb.clone)
    sb._git("fetch", "-q", "origin",
            "+refs/heads/scarthgap:refs/heads/scarthgap", cwd=sb.clone)
    sb._git("checkout", "-qb", "pr179", base, cwd=sb.clone)
    branch_edit = sb._commit(
        sb.clone, "classes/contested.inc", b'C = "base"\nD = "branch"\n',
        "cyclonedx-export: Extend the contested class",
        ("+semver: feature",))
    companion = sb._commit(sb.clone, "classes/companion.inc", b'K = "1"\n',
                           "cyclonedx-export: Add the companion class")
    sb._git("push", "-q", "origin", "pr179", cwd=sb.clone)
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    sb._commit(sb.clone, "classes/contested.inc", b'C = "main"\n',
               "cyclonedx-export: Retune the contested class on main")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    merged = sb._git("merge", "-q", "--no-ff", "--no-commit", "pr179",
                     cwd=sb.clone)
    assert merged.returncode != 0, "the scenario must actually conflict"
    kept = sb._git("checkout", "--ours", "--", "classes/contested.inc",
                   cwd=sb.clone)
    assert kept.returncode == 0, kept.stderr
    sb._git("add", "--all", cwd=sb.clone)
    sb._git("commit", "-q", "--no-gpg-sign", "-m",
            "Merge pull request #179 from feature", cwd=sb.clone)
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    merge = sb.rev_parse("HEAD")
    sb.pr_json = sb.root / "pr179.json"
    sb.pr_json.write_text(json.dumps({
        "state": "MERGED", "mergedAt": "2026-01-01T00:00:00Z",
        "mergeCommit": {"oid": merge},
        "commits": [{"oid": oid} for oid in (branch_edit, companion)],
        "baseRefName": "main",
        "url": "https://github.com/iris-GmbH/meta-cyclonedx/pull/179",
    }) + "\n")
    assert sb._git("diff-tree", "--cc", "-r", "--no-commit-id", merge,
                   cwd=sb.clone).stdout.strip() == "", (
        "the combined diff must stay empty for this scenario to prove "
        "anything: the merge took whole files from its parents")

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    commits = [c["id"] for c in res.report["source"]["commits"]]
    assert commits == [merge], (
        "the merge's net content is the source, with the branch commits as "
        "its provenance")
    branch = res.report["targets"][0]["branch"]
    ref = _observe(sb, branch)
    assert sb.show(ref, "classes/companion.inc") == b'K = "1"\n', (
        "everything the merge brought stays in the backport")
    assert sb.show(ref, "classes/contested.inc") == b'C = "base"\n', (
        "the merge kept development's whole file, so what the branch wrote "
        "into it never reaches the backport")
    added = _commits(sb, "scarthgap", ref)
    assert len(added) == 1, added
    body = " ".join(item["body"] for item in added)
    assert f"(cherry picked from commit {merge})" in body
    assert branch_edit in body and companion in body, (
        "the commits the net commit collapses stay named in the provenance")


def test_a_rebase_merged_pull_request_backports_every_landed_commit(tmp_path):
    """A landed tip from a multi-commit rebase is not the whole change.

    GitHub names the last landed commit as the merge commit; taking only
    that tip would silently drop every earlier commit of the rebase from
    every release, so the landed segment - every commit between the old
    development tip and the landed tip - is the source."""
    sb = Sandbox(tmp_path / "sb")
    sb._git("checkout", "-qb", "pr179", "main", cwd=sb.clone)
    sb._commit(sb.clone, "classes/feature-a.inc", b'A = "1"\n',
               "cyclonedx-export: Add feature switch A",
               ("+semver: feature",))
    sb._commit(sb.clone, "classes/feature-b.inc", b'B = "2"\n',
               "cyclonedx-export: Add feature switch B")
    sb._git("push", "-q", "origin", "pr179", cwd=sb.clone)
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    picked = sb._git("cherry-pick", "pr179~1", "pr179", cwd=sb.clone)
    assert picked.returncode == 0, picked.stderr  # the rebase-merge landing
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    landed_a, tip = sb.rev_parse("HEAD^"), sb.rev_parse("HEAD")
    sb.script_merged_pr(179, [landed_a, tip])  # gh names the landed chain

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    branch = res.report["targets"][0]["branch"]
    ref = _observe(sb, branch)
    added = _commits(sb, "scarthgap", ref)
    assert len(added) == 2, (
        f"every commit that landed in the rebase is backported, not just "
        f"the tip gh called mergeCommit: {added}")
    assert sb.show(ref, "classes/feature-a.inc") == b'A = "1"\n'
    assert sb.show(ref, "classes/feature-b.inc") == b'B = "2"\n'


def test_an_acceptance_check_without_execution_evidence_is_not_passed(tmp_path):
    """``true`` exits 0 without having built or run anything.

    The acceptance seam promises output with counts to read; a command that
    reports no counts at all gave no evidence its builds ran, and an
    acceptance check that ran nothing blocks publication exactly like a
    failed one - it never reads as passed.  The repository checks keep the
    plain exit-status semantics; their command is arbitrary."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 acceptance_command="true")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    checks = {c["name"]: c for c in res.report["targets"][0]["checks"]}
    acceptance = checks["yocto-acceptance-build"]
    assert acceptance["result"] == "not-run"
    assert "no execution evidence" in acceptance["detail"]
    assert checks["repository-checks"]["result"] == "passed", (
        "the arbitrary repository-checks command keeps exit-status semantics")
    assert res.report["targets"][0]["push"]["result"] == "not-attempted"
    assert f"backport/{short}-scarthgap" not in set(sb.remote_branches())
