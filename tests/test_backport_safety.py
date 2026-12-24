# SPDX-License-Identifier: MIT
"""The safety rails the backport engine may not reason its way past.

Each rule here is git's own verdict, never a reading of history: whether work is
prepared comes from the run record; renderer parity (ADR-0014) from the renderer
blob; whether a release already holds a change from its tree entries, mode
included; what a pull request landed as from the reviewed patch applied to a
candidate base, tree compared against tree; a check's outcome from its own
output; and publication from a create-only lease.  Each test names the failure it
exists to keep out.
"""
import json

from backport_sandbox import (ADAPTER, ENGINE, RENDERER, RENDERER_CONTENT,
                              Sandbox)

OPTIONAL_INC = "classes/extra-components.inc"
MISSING_NAME = "CX_DEFAULT_OPTIONAL_COMPONENTS"
OPTIONAL_CONTENT = (
    b'OPTIONAL_COMPONENTS ??= "${CX_DEFAULT_OPTIONAL_COMPONENTS}"\n')
FALLBACK = f'{MISSING_NAME} ??= ""\n'
FEATURE_RENDERER = RENDERER_CONTENT + b"\ndef render_optional(doc):\n    return []\n"


def _observe(sb, branch):
    return sb.observe(branch)


def _commits(sb, release, ref):
    return sb.commits_on(release, ref)


def _by_release(report):
    return {target["release"]: target for target in report["targets"]}


def _backport_branches(sb):
    return [name for name in sb.remote_branches()
            if name.startswith("backport/")]


def _gap_facts(sb, *releases):
    """Declare the same upstream gap for each release named."""
    return sb.write_layer_facts({
        release: {"layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
                  "missing": [{"name": MISSING_NAME,
                               "provided-by": "oe-core >= 6.0",
                               "fallback": FALLBACK.strip()}]
                  } for release in releases})


def _record(sb, sha, release):
    """The run record ``prepare`` leaves behind for one prepared target."""
    path = sb.clone / ".backport" / f"run-{sha[:7]}-{release}.json"
    assert path.exists(), f"no run record at {path}"
    return json.loads(path.read_text())


# --- S1: reuse is recorded state, never an inference about history --------------


def test_a_half_applied_backport_is_refused_not_published(tmp_path):
    """Picks that came from somewhere else are not this run's work.

    The round-4 defect: a two-commit backport whose first pick landed and
    whose second never did was recognised as prepared work by reading the
    branch's history, and published half a change.  Nothing records that
    branch, so the only honest answer is to refuse it."""
    sb = Sandbox(tmp_path / "sb")
    sb._git("checkout", "-qb", "pr179", "main", cwd=sb.clone)
    first = sb._commit(sb.clone, "classes/feature-a.inc", b'A = "1"\n',
                       "cyclonedx-export: Add feature switch A",
                       ("+semver: feature",))
    second = sb._commit(sb.clone, "classes/feature-a.inc",
                        b'A = "1"\nB = "2"\n',
                        "cyclonedx-export: Extend feature switch A")
    sb._git("push", "-q", "origin", "pr179", cwd=sb.clone)
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    tip = sb._git("cherry-pick", "pr179~1", "pr179", cwd=sb.clone)
    assert tip.returncode == 0, tip.stderr  # the rebase-merge landing
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    landed_first, landed_second = sb.rev_parse("HEAD^"), sb.rev_parse("HEAD")
    sb.script_merged_pr(179, [landed_first, landed_second])

    # the branch a run that died after the first pick leaves behind: one
    # commit with provenance, the second commit missing, no run record
    short = landed_first[:7]
    branch = f"backport/{short}-scarthgap"
    worktree = sb.clone / ".backport" / f"{short}-scarthgap"
    worktree.parent.mkdir(exist_ok=True)
    added = sb._git("worktree", "add", "-q", "-b", branch, str(worktree),
                    sb.rev_parse("scarthgap"), cwd=sb.clone)
    assert added.returncode == 0, added.stderr
    picked = sb._git("cherry-pick", "-x", landed_first, cwd=worktree)
    assert picked.returncode == 0, picked.stderr

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    target = _by_release(res.report)["scarthgap"]
    assert "not this run" in target["reason"] or "run record" in target["reason"], (
        target["reason"])
    assert target["push"]["result"] == "not-attempted"
    assert target["pull_request"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "a half-applied backport is never published")
    assert not [call for call in sb.gh_calls() if call[:2] == ["pr", "create"]]
    assert sb.rev_parse(branch, cwd=sb.clone) == sb.rev_parse(
        "HEAD", cwd=worktree), "the existing work is left exactly as found"


def test_a_recorded_branch_that_changed_is_refused(tmp_path):
    """Same name, different state: the record settles it.

    A branch whose tip is no longer the commit the record names - here one
    commit added under the adaptation's own subject - is not this run's
    prepared work, whatever its history looks like."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    branch = f"backport/{short}-scarthgap"
    prepared = sb.run("prepare", "--source", sha, "--target", "scarthgap")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    assert _record(sb, sha, "scarthgap")["commit"] == (
        prepared.report["targets"][0]["commit"])
    sb._git("worktree", "remove", "--force",
            str(sb.clone / ".backport" / f"{short}-scarthgap"), cwd=sb.clone)
    extra = sb.root / "extra"
    sb._git("worktree", "add", "-q", str(extra), branch, cwd=sb.clone)
    sb._commit(extra, ADAPTER,
               sb.show(sb.rev_parse("HEAD"), ADAPTER) + b"# extra work\n",
               "cyclonedx-export: Adapt the backported change for scarthgap")
    sb._git("worktree", "remove", "--force", str(extra), cwd=sb.clone)

    res = sb.run("publish", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    target = _by_release(res.report)["scarthgap"]
    assert target["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb)


def test_a_recorded_branch_is_reused_by_verify_publish_and_resume(tmp_path):
    """The record is what the later phases read, and what a resume reads.

    ``verify``/``publish`` continue the branch ``prepare`` built, and a run
    that paused for a shared prerequisite re-attaches the branches of the
    releases it had already prepared - because the record says so, not
    because the commits look right."""
    sb = Sandbox(tmp_path / "sb")
    source = sb.add_dev_commit(subject="cyclonedx-export: Export one more field",
                               path=OPTIONAL_INC, content=b'KNOB ??= "1"\n')
    prereq = sb.dev_patch(RENDERER,
                          RENDERER_CONTENT + b"\ndef shared():\n    return 1\n",
                          name="shared-renderer.patch")

    prepared = sb.run("prepare", "--source", source, "--target", "wrynose")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    wrynose_commit = prepared.report["targets"][0]["commit"]

    verified = sb.run("verify", "--source", source, "--target", "wrynose")
    assert verified.returncode == 0, (verified.report, verified.stderr)
    assert _by_release(verified.report)["wrynose"]["commit"] == wrynose_commit
    assert _by_release(verified.report)["wrynose"]["renderer"]["identical"]

    published = sb.run("publish", "--source", source, "--target", "wrynose")
    assert published.returncode == 0, (published.report, published.stderr)
    target = _by_release(published.report)["wrynose"]
    assert target["commit"] == wrynose_commit
    assert target["push"]["result"] == "pushed"
    assert len(_commits(sb, "wrynose", _observe(sb, target["branch"]))) == 1, (
        "the reused branch carries the change exactly once")

    # scarthgap now waits for shared work; wrynose's recorded branch is still
    # there when this second run comes back for it
    resumed = sb.run("run", "--source", source, "--target", "wrynose",
                     "--target", "scarthgap", "--renderer-prerequisite",
                     f"scarthgap={prereq}")
    assert resumed.returncode == 1, (resumed.report, resumed.stderr)
    wrynose = _by_release(resumed.report)["wrynose"]
    assert wrynose["commit"] == wrynose_commit, (
        "the run that pauses for other work keeps the branch it recorded")
    assert "not this run" not in wrynose["reason"], wrynose["reason"]
    assert wrynose["push"]["result"] == "failed" and "already exists" in (
        wrynose["push"]["detail"]), (
        "the branch was continued to publication again, which then refuses to "
        "move the ref the remote already holds")
    assert len(_commits(sb, "wrynose", _observe(sb, wrynose["branch"]))) == 1, (
        "the reused branch carries the change exactly once")
    assert _by_release(resumed.report)["scarthgap"]["decision"] == "paused"


# --- S2: an adaptation publishes only when this run re-verified it ---------------


def test_dropping_the_facts_on_the_rerun_never_unblocks_an_adaptation(tmp_path):
    """Forgetting ``--layer-facts`` cannot turn blocked work into a pass.

    The branch carries a release-specific adaptation commit for a declared
    gap.  A rerun without the facts cannot assess that gap, so it must say
    so and publish nothing - not fall back to trusting the commits."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(subject="cyclonedx-export: Export optional components",
                            path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    _gap_facts(sb, "scarthgap")
    patch = sb.release_patch("scarthgap", ADAPTER,
                             sb.show(sb.remote_head("scarthgap"), ADAPTER)
                             + FALLBACK.encode())
    first = sb.run("run", "--source", sha, "--target", "scarthgap",
                   "--decision", "scarthgap=backport",
                   "--adaptation", f"scarthgap={patch}")
    assert first.returncode == 0, (first.report, first.stderr)
    published = sb.remote_head(f"backport/{sha[:7]}-scarthgap")
    calls = len([call for call in sb.gh_calls()
                 if call[:2] == ["pr", "create"]])

    again = sb.run("run", "--source", sha, "--target", "scarthgap",
                   "--decision", "scarthgap=backport",
                   "--adaptation", f"scarthgap={patch}", layer_facts=None)
    assert again.returncode == 1, (again.report, again.stderr)
    target = _by_release(again.report)["scarthgap"]
    assert "facts not supplied on the rerun" in target["reason"]
    assert target["push"]["result"] == "not-attempted"
    assert target["pull_request"]["result"] == "not-attempted"
    assert sb.remote_head(f"backport/{sha[:7]}-scarthgap") == published, (
        "the rerun publishes nothing new on work it could not re-verify")
    assert len([call for call in sb.gh_calls()
                if call[:2] == ["pr", "create"]]) == calls, (
        "no pull request may come out of a rerun that could not verify")

# --- S3: parity is the blob, never a patch-id in history ----------------------


def _dev_patch(sb, files, name="adaptation.patch"):
    """A patch authored against the development tip that changes ``files``."""
    worktree = sb.root / f"wt-{name}"
    sb._git("worktree", "add", "-q", "--detach", str(worktree),
            sb.rev_parse("main"), cwd=sb.clone)
    for path, content in files.items():
        target = worktree / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    sb._git("add", "-A", cwd=worktree)
    diff = sb._git("diff", "--binary", "--cached", cwd=worktree)
    assert diff.returncode == 0 and diff.stdout.strip(), diff.stderr
    sb._git("worktree", "remove", "--force", str(worktree), cwd=sb.clone)
    patch = sb.root / name
    patch.write_text(diff.stdout)
    return patch


def _renderer_drift(sb, release):
    """``release`` carried the development renderer and had it taken back."""
    later = sb.add_dev_commit(subject="meta_cyclonedx: Sort components",
                             path=RENDERER,
                             content=RENDERER_CONTENT + b"\n# sorted\n",
                             trailers=("+semver: patch",))
    return later


def test_a_reverted_renderer_sync_is_not_parity(tmp_path):
    """The blob is the only evidence parity exists.

    A release that received the development renderer once and then reverted
    that commit still has the patch in its history, so a patch-id shortcut
    calls its renderer "already there" and the branch is built and published
    without the parity ADR-0014 demands.  The bytes say otherwise."""
    sb = Sandbox(tmp_path / "sb")
    later = _renderer_drift(sb, "scarthgap")
    picked = sb.cherry_pick_onto("scarthgap", later)
    sb.revert_on("scarthgap", picked)
    adapter_only = sb.add_dev_commit(
        subject="cyclonedx-export: Export one more field",
        path="classes/one-more-field.inc", content=b'KNOB ??= "1"\n')
    tip = sb.remote_head("scarthgap")

    res = sb.run("run", "--source", adapter_only, "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["branch"] is None and scarthgap["worktree"] is None, (
        "a reverted renderer sync leaves the renderer short of development, "
        "which is imported scope and may not be papered over")
    assert "--approve-renderer-scope" in scarthgap["reason"]
    assert scarthgap["renderer"]["identical"] is False
    assert not _backport_branches(sb)
    assert sb.remote_head("scarthgap") == tip
    assert "patch_on_release" not in ENGINE.read_text(), (
        "no patch-id shortcut may decide parity")

    approved = sb.run("run", "--source", adapter_only, "--target", "scarthgap",
                      "--approve-renderer-scope")
    assert approved.returncode == 0, (approved.report, approved.stderr)
    ref = _observe(sb, _by_release(approved.report)["scarthgap"]["branch"])
    assert sb.show(ref, RENDERER) == sb.show(sb.rev_parse("main"), RENDERER)


# --- S4/S5: a landed merge lands its net content ------------------------------


def _merge_that_kept_developments_file(sb):
    """A pull request whose contested file the merge kept whole from main."""
    base = sb._commit(sb.clone, "classes/contested.inc", b'C = "base"\n',
                      "cyclonedx-export: Add the contested class",
                      ("+semver: feature",))
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    seed = sb.root / "seed-scarthgap"
    sb._git("worktree", "add", "-q", str(seed), "scarthgap", cwd=sb.clone)
    assert sb._git("cherry-pick", "-x", base, cwd=seed).returncode == 0
    sb._git("push", "-q", "origin", "scarthgap", cwd=seed)
    sb._git("worktree", "remove", "--force", str(seed), cwd=sb.clone)
    sb._git("fetch", "-q", "origin",
            "+refs/heads/scarthgap:refs/heads/scarthgap", cwd=sb.clone)
    sb._git("checkout", "-qb", "pr179", base, cwd=sb.clone)
    branch_edit = sb._commit(
        sb.clone, "classes/contested.inc", b'C = "base"\nD = "branch"\n',
        "cyclonedx-export: Extend the contested class", ("+semver: feature",))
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
    return merge, branch_edit, companion


def test_a_merge_that_rejected_branch_content_lands_only_what_landed(tmp_path):
    """What a merge kept from development is what the backport carries.

    Replaying the pull request's commits and then the merge on top put
    content the merge had *rejected* back onto the release branch - the
    file the merge took whole from development came out with the branch's
    edit in it.  Landing the merge's net diff applies nothing separately,
    so the rejected content has no way to come along."""
    sb = Sandbox(tmp_path / "sb")
    merge, branch_edit, companion = _merge_that_kept_developments_file(sb)

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    assert [c["id"] for c in res.report["source"]["commits"]] == [merge], (
        "a merge whose net result differs from its branch's cumulative diff "
        "lands its net content, and the branch commits are provenance")
    target = _by_release(res.report)["scarthgap"]
    ref = _observe(sb, target["branch"])
    added = _commits(sb, "scarthgap", ref)
    assert len(added) == 1, added
    assert sb.show(ref, "classes/contested.inc") == b'C = "base"\n', (
        "the merge kept development's whole file, so the branch's edit to "
        "it never lands on the backport branch")
    assert b'D = "branch"' not in sb.show(ref, "classes/contested.inc")
    assert sb.show(ref, "classes/companion.inc") == b'K = "1"\n', (
        "the content the merge did bring still lands")
    body = " ".join(item["body"] for item in added)
    assert f"(cherry picked from commit {merge})" in body
    assert branch_edit in body and companion in body, (
        "the commits the net commit collapses are named in the provenance")


def test_a_squash_merged_pull_request_lands_its_single_landed_commit(tmp_path):
    """N commits were reviewed, one landed: the landed one is the source.

    The recorded commit list is provenance for the squash, never N commits
    to look for in history - guessing a wider range would drag unrelated
    development commits into every release."""
    sb = Sandbox(tmp_path / "sb")
    merge, (first, second) = sb.add_merged_pr(179, squash=True)

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    assert [c["id"] for c in res.report["source"]["commits"]] == [merge]
    target = _by_release(res.report)["scarthgap"]
    ref = _observe(sb, target["branch"])
    assert sb.show(ref, "classes/feature-a.inc") == b'A = "1"\nB = "2"\n'
    body = " ".join(item["body"] for item in _commits(sb, "scarthgap", ref))
    assert f"(cherry picked from commit {merge})" in body
    assert first in body and second in body, (
        "the squash's reviewed commits stay in the provenance")


def test_a_landed_range_that_does_not_match_the_pull_request_stops(tmp_path):
    """No matching landed set means no guess about a wider one.

    ``gh`` named two commits while development holds a different landed
    segment; picking the N most recent commits anyway would backport
    somebody else's older development work."""
    sb = Sandbox(tmp_path / "sb")
    sb._git("checkout", "-qb", "pr179", "main", cwd=sb.clone)
    sb._commit(sb.clone, "classes/feature-a.inc", b'A = "1"\n',
               "cyclonedx-export: Add feature switch A", ("+semver: feature",))
    sb._commit(sb.clone, "classes/feature-b.inc", b'B = "2"\n',
               "cyclonedx-export: Add feature switch B")
    sb._commit(sb.clone, "classes/feature-c.inc", b'C = "3"\n',
               "cyclonedx-export: Add feature switch C")
    sb._git("push", "-q", "origin", "pr179", cwd=sb.clone)
    reviewed = sb.rev_parse("pr179~2")
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    sb._commit(sb.clone, "docs/notes.md", b"# unrelated\n",
               "docs: Unrelated development work")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    landed = sb._git("cherry-pick", "pr179~1", "pr179", cwd=sb.clone)
    assert landed.returncode == 0, landed.stderr  # two of the three landed
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    sb.script_merged_pr(179, [reviewed, sb.rev_parse("HEAD^"),
                              sb.rev_parse("HEAD")])

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 2, (res.report, res.stderr)
    assert res.report["status"] == "stopped"
    assert "#179" in res.report["reason"]
    assert not _backport_branches(sb)


# --- S6: equivalence is blob equality; git answers the rest -------------------


def test_no_landed_set_is_ever_decided_by_reading_diff_text(tmp_path):
    """Identity is decided by git applying patches, never by reading diff text.

    Earlier rounds stripped context out of diffs, counted lines and
    reverse-applied patches, and every round found a history the reading got
    wrong.  What replaced it asks git: blobs and tree entries, and the reviewed
    patch applied to a candidate base with the resulting tree compared against
    the landed one.  The inference functions of those rounds stay out, and so do
    the ways of reading an identity out of diff text: patch ids, similarity
    statistics, line carrying.  Diff text is still read where it is not a
    verdict - ``requirements`` collects the names a change adds, to ask which
    dependencies a release lacks."""
    text = ENGINE.read_text()
    for gone in ("lines_carried", "path_corroborates", "applies_against",
                 "patch_on_release", "is_prepared_work", "difflib",
                 "--patch-id", "--numstat"):
        assert gone not in text, f"{gone} is in the engine"


def test_an_intact_backport_in_an_edited_file_resolves_through_an_empty_pick(
        tmp_path):
    """A release that edited the file elsewhere is git's problem, not ours.

    Corroboration by line set used to declare this equivalent; the honest
    pair is an empty pick (already applied) or a conflict for a human.  Here
    the pick comes back empty, and that pick - not a line walk - is the
    evidence."""
    sb = Sandbox(tmp_path / "sb")
    knobs = "classes/knobs.inc"
    base = b"\n".join(b'KNOB_%d = "%d"' % (n, n) for n in range(1, 21)) + b"\n"
    sb._commit(sb.clone, knobs, base, "cyclonedx-export: Add the shared knobs",
               ("+semver: feature",))
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    sb.squash_backport_onto("wrynose", knobs, base,
                            "cyclonedx-export: Add the shared knobs")
    sha = sb._commit(sb.clone, knobs,
                     base.replace(b'KNOB_5 = "5"\n',
                                  b'KNOB_5 = "5"\nEXTRA = "2"\n'),
                     "cyclonedx-export: Add one more knob")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    assert sb.cherry_pick_onto("wrynose", sha)
    seeded = sb.squash_backport_onto(
        "wrynose", knobs,
        base.replace(b'KNOB_5 = "5"\n', b'KNOB_5 = "5"\nEXTRA = "2"\n')
        + b'# release-local note, added later\n',
        "docs: note the release-local knob")

    res = sb.run("run", "--source", sha, "--target", "wrynose")
    wrynose = _by_release(res.report)["wrynose"]
    assert wrynose["decision"] == "already-backported", wrynose["reason"]
    assert "empty" in wrynose["equivalence"]["evidence"], (
        "git's own verdict is the evidence, not a walk over the file's lines: "
        + wrynose["equivalence"]["evidence"])
    assert not [b for b in sb.remote_branches() if b.endswith("-wrynose")]
    assert sb.remote_head("wrynose") == seeded


def test_swapped_assignments_are_never_declared_equivalent(tmp_path):
    """The same lines in another order are not the same change.

    The release took the swap and added a note under it; a reverse-apply or
    line walk calls that equivalent and ships nothing.  The blob says the
    files differ, and the cherry-pick that comes back empty is what says the
    change is there."""
    sb = Sandbox(tmp_path / "sb")
    base = (b'HEAD = "anchor"\nA2 = "a"\nA3 = "a"\nHIGH = "fast"\n'
            b'LOW = "slow"\nT1 = "t"\nT2 = "t"\nT3 = "t"\n')
    sb._commit(sb.clone, "classes/priority.inc", base,
               "cyclonedx-export: Add the priority knobs",
               ("+semver: feature",))
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    change = sb._commit(
        sb.clone, "classes/priority.inc",
        base.replace(b'HIGH = "fast"\nLOW = "slow"\n',
                     b'LOW = "slow"\nHIGH = "fast"\n'),
        "cyclonedx-export: Evaluate the slow default first")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    sb.squash_backport_onto(
        "blacksail", "classes/priority.inc",
        base.replace(b'HIGH = "fast"\nLOW = "slow"\n',
                     b'LOW = "slow"\nHIGH = "fast"\n') + b'# note\n',
        "cyclonedx-export: Note the priority knobs (blacksail)")

    res = sb.run("run", "--source", change, "--target", "blacksail")
    blacksail = _by_release(res.report)["blacksail"]
    assert blacksail["decision"] == "already-backported", blacksail["reason"]
    assert "empty" in blacksail["equivalence"]["evidence"], (
        "no reverse-applied patch and no line walk may call this equivalent; "
        "only a pick that has nothing left to apply does: "
        + blacksail["equivalence"]["evidence"])
    assert not [b for b in sb.remote_branches() if b.endswith("-blacksail")]


# --- S8: the gap must be gone from the whole tree -----------------------------


def test_a_reference_the_adaptation_left_elsewhere_keeps_the_gap_open(tmp_path):
    """The name may not survive anywhere in the prepared tree.

    Scanning only the paths the source touched let an adaptation that moved
    the dependency into a file of its own read as a resolution: the release
    branch still reaches for what its upstream does not provide."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(subject="cyclonedx-export: Export optional components",
                            path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    _gap_facts(sb, "scarthgap")
    leaky = _dev_patch(sb, {OPTIONAL_INC: b'OPTIONAL_COMPONENTS ??= ""\n',
                            "classes/leak.inc":
                                f'LEAK = "${{{MISSING_NAME}}}"\n'.encode()})

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={leaky}")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert MISSING_NAME in scarthgap["reason"]
    assert "unresolved" in scarthgap["reason"]
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "a branch that still reaches for the unavailable name anywhere in "
        "its tree is never published")


# --- S9: any pytest-shaped check reports what ran -----------------------------


def test_a_repository_check_that_collected_nothing_is_not_passed(tmp_path):
    """A pytest command that collected without executing did not check.

    The executed-count rule cannot stop at the acceptance seam: any check
    whose command says pytest (or whose output does) has to report what it
    executed.  An arbitrary shell command keeps plain exit-status semantics."""
    sb = Sandbox(tmp_path / "sb")
    suite = tmp_path / "collected-only"
    suite.mkdir()
    (suite / "test_nothing.py").write_text("def test_x():\n    assert True\n")
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 check_command="python3 -m pytest -q -p no:cacheprovider "
                               "--collect-only " + str(suite))
    assert res.returncode == 1, (res.report, res.stderr)
    checks = {c["name"]: c for c in _by_release(res.report)["scarthgap"]["checks"]}
    assert checks["repository-checks"]["result"] == "not-run"
    assert not checks["repository-checks"]["executed"], (
        "a pytest-shaped check either counts tests or ran none")
    assert _by_release(res.report)["scarthgap"]["push"]["result"] == "not-attempted"
    assert f"backport/{short}-scarthgap" not in set(sb.remote_branches())


def test_a_commit_that_was_already_there_does_not_block_publication(tmp_path):
    """What was never picked cannot be demanded of the branch later.

    The first of two landed commits already sat on the release, so its pick
    came out empty and the branch carries one provenance line where the source
    names two commits.  Validation that demanded a line for each of them
    refused the very branch `prepare` had just made, so a backport that was
    partly redundant could never be published in stages."""
    sb = Sandbox(tmp_path / "sb")
    _merge, landed = sb.add_merged_pr(179)
    sb.squash_backport_onto("scarthgap", "classes/feature-a.inc",
                            b'A = "1"\n',
                            "cyclonedx-export: Ship feature switch A")

    prepared = sb.run("prepare", "--source", "#179", "--target", "scarthgap")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    target = _by_release(prepared.report)["scarthgap"]
    assert landed[0] in target["already_applied"], target["already_applied"]
    assert target["commit"], f"nothing was prepared: {target['reason']}"

    # a phase that reuses the branch replays none of the picks, so it must not
    # rewrite the record from an empty slate either
    checked = sb.run("verify", "--source", "#179", "--target", "scarthgap")
    assert checked.returncode == 0, (checked.report, checked.stderr)

    published = sb.run("publish", "--source", "#179", "--target", "scarthgap")
    assert published.returncode == 0, (published.report, published.stderr)
    again = _by_release(published.report)["scarthgap"]
    assert "not this run" not in again.get("reason", ""), again["reason"]
    assert again["push"]["result"] == "pushed", again["push"]

    observed = sb.observe(again["branch"])
    added = sb.commits_on("scarthgap", observed)
    assert [c["subject"] for c in added] == [
        "cyclonedx-export: Extend feature switch A"], added
    assert f"(cherry picked from commit {landed[1]})" in added[0]["body"], (
        added[0]["body"])


HELPER = "scripts/cx-helper.sh"
HELPER_BODY = b"#!/bin/sh\necho helper\n"


def test_a_rebased_pull_request_still_resolves_after_unrelated_edits(tmp_path):
    """Replayed onto other work in the same file, it is still this change.

    Comparing rendered diffs compares blob ids and hunk line numbers, which a
    rebase onto newer development history changes without changing the edit:
    the pull request would be rejected as unresolvable."""
    sb = Sandbox(tmp_path / "sb")

    def file_text(header="v1", a="0", z="keep"):
        """A file long enough that three edits to it cannot share a hunk."""
        middle = "".join(f'pad{i} = "{i}"\n' for i in range(1, 12))
        tail = "".join(f'tail{i} = "{i}"\n' for i in range(1, 12))
        return (f'header = "{header}"\n{middle}A = "{a}"\n{tail}Z = "{z}"\n'
                .encode())

    base = sb.add_dev_commit(subject="classes: Open the feature file",
                             path="classes/feature-a.inc",
                             content=file_text(),
                             trailers=("+semver: feature",))
    # the release carries the file too, with its own header line untouched by
    # the pull request
    sb.cherry_pick_onto("scarthgap", base)
    sb._git("checkout", "-qb", "pr179", base, cwd=sb.clone)
    sb._commit(sb.clone, "classes/feature-a.inc", file_text(a="1"),
               "cyclonedx-export: Enable switch A", ("+semver: feature",))
    sb._commit(sb.clone, "classes/feature-a.inc", file_text(a="1", z="dev"),
               "cyclonedx-export: Move switch Z to development")
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    # unrelated development work on another line of the same file, after which
    # the pull request was replayed by a rebase merge
    sb._commit(sb.clone, "classes/feature-a.inc", file_text(header="v2"),
               "classes: Bump the file header")
    reviewed = sb._git("rev-list", "--reverse", "main..pr179",
                       cwd=sb.clone).stdout.split()
    checkout = sb._git("checkout", "-q", "pr179", cwd=sb.clone)
    assert checkout.returncode == 0, checkout.stderr
    landed = sb._git("rebase", "-q", "main", cwd=sb.clone)
    assert landed.returncode == 0, landed.stderr
    first, second = sb._git("rev-list", "--reverse", "main..pr179",
                            cwd=sb.clone).stdout.split()
    assert [first, second] != reviewed, (
        "a rebase merge replays the reviewed commits as new objects, which is"
        " the whole point of the scenario")
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    fast = sb._git("merge", "-q", "--ff-only", "pr179", cwd=sb.clone)
    assert fast.returncode == 0, fast.stderr
    sb._git("branch", "-q", "-D", "pr179", cwd=sb.clone)
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    # the pull request names what was reviewed before the replay
    sb.script_merged_pr(179, reviewed, merge=second)

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    source = res.report["source"]
    assert source["resolution"] == "content", source["resolution"]
    assert [c["id"] for c in source["commits"]] == [first, second], (
        source["commits"])
    target = _by_release(res.report)["scarthgap"]
    assert target["push"]["result"] == "pushed", target["push"]
    observed = sb.observe(target["branch"])
    shipped = sb.show(observed, "classes/feature-a.inc", cwd=sb.clone)
    assert shipped == file_text(a="1", z="dev"), (
        "the reviewed lines move and the release-local header stays, so the "
        f"resolution came from content, not shipped: {shipped!r}")


def test_a_pull_request_whose_commits_are_unavailable_stops_rather_than_guesses(
        tmp_path):
    """Several reviewed commits, none of them here: subjects decide nothing.

    The clone never saw the reviewed objects and the forge's pull-request ref
    could not be fetched, so the only signal left is commit subjects - and a
    neighbouring development commit can carry the same subject.  The run stops
    and says what is missing instead of publishing an unrelated change."""
    sb = Sandbox(tmp_path / "sb")
    # a second clone of the shared upstream, so the reviewed objects are
    # genuinely absent from the repository the engine works in
    other = tmp_path / "other"
    cloned = sb._run(["git", "clone", "-q", str(sb.upstream), str(other)])
    assert cloned.returncode == 0, cloned.stderr
    for args in (["config", "user.name", "Other Author"],
                 ["config", "user.email", "other@example.invalid"],
                 ["checkout", "-qb", "pr179", "origin/main"]):
        assert sb._git(*args, cwd=other).returncode == 0
    feature = other / "classes" / "feature-a.inc"
    feature.parent.mkdir(parents=True, exist_ok=True)
    feature.write_bytes(b'A = "1"\n')
    assert sb._git("add", "-A", cwd=other).returncode == 0
    assert sb._git("commit", "-q", "--no-gpg-sign", "-m",
                   "cyclonedx-export: Add feature switch A\n\n"
                   "+semver: feature", cwd=other).returncode == 0
    feature.write_bytes(b'A = "1"\nB = "2"\n')
    assert sb._git("commit", "-q", "-am",
                   "cyclonedx-export: Extend feature switch A",
                   cwd=other).returncode == 0
    reviewed = sb._git("rev-list", "--reverse", "origin/main..pr179",
                       cwd=other).stdout.split()
    pushed = sb._git("push", "-q", "origin", "pr179", cwd=other)
    assert pushed.returncode == 0, pushed.stderr
    # the neighbouring development commit shares the first reviewed subject
    neighbour = sb.add_dev_commit(
        subject="cyclonedx-export: Add feature switch A",
        path="conf/distro-note.inc", content=b'NOTE = "unrelated"\n')
    sb._commit(sb.clone, "classes/feature-a.inc", b'A = "1"\nB = "2"\n',
               "cyclonedx-export: Extend feature switch A")
    squash = sb.rev_parse("HEAD")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    sb.script_merged_pr(179, reviewed, merge=squash,
                        headlines={reviewed[0]: "cyclonedx-export: Add "
                                               "feature switch A",
                                   reviewed[1]: "cyclonedx-export: Extend "
                                               "feature switch A"})

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 2, (res.report, res.stderr)
    assert res.report["status"] == "stopped", res.report
    reason = res.report["reason"]
    assert "does not have reviewed commits" in reason, reason
    assert reviewed[0][:10] in reason and reviewed[1][:10] in reason, reason
    assert "refs/pull/179/head" in reason, reason
    assert f"backport/{squash[:7]}-scarthgap" not in set(sb.remote_branches())
    assert f"backport/{neighbour[:7]}-scarthgap" not in set(
        sb.remote_branches())


def test_a_mode_change_is_a_change_and_not_already_backported(tmp_path):
    """Same bytes, different mode: still a change the release does not have.

    Equivalence compared blob ids, so the release that carried the helper
    without its executable bit was called already backported and the mode
    change was never ported at all."""
    sb = Sandbox(tmp_path / "sb")
    added = sb.add_dev_commit(subject="scripts: Add the helper script",
                              path=HELPER, content=HELPER_BODY,
                              trailers=("+semver: feature",))
    sb.cherry_pick_onto("scarthgap", added)
    assert sb.mode_at("scarthgap", HELPER) == "100644"
    chmod = sb.add_dev_mode_change(HELPER)

    res = sb.run("run", "--source", chmod, "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    target = _by_release(res.report)["scarthgap"]
    assert target["decision"] != "already-backported", target["equivalence"]
    assert "mode" in target["equivalence"]["evidence"], target["equivalence"]
    assert sb.mode_at(target["branch"], HELPER) == "100755"
    assert target["push"]["result"] == "pushed", target["push"]


def test_a_squash_merged_pull_request_does_not_inherit_its_neighbour(tmp_path):
    """The landed commit of a squash merge is one commit, whatever its subject.

    The chain rule took the ``N`` most recent development commits whenever
    their subjects lined up with the reviewed ones.  A squash merge sits on top
    of unrelated work, so a neighbouring commit whose subject happened to match
    the first reviewed commit joined the set and got backported along with the
    change."""
    sb = Sandbox(tmp_path / "sb")
    sb._git("checkout", "-qb", "pr179", "main", cwd=sb.clone)
    first = sb._commit(sb.clone, "classes/feature-a.inc", b'A = "1"\n',
                       "cyclonedx-export: Add feature switch A",
                       ("+semver: feature",))
    second = sb._commit(sb.clone, "classes/feature-a.inc", b'A = "1"\nB = "2"\n',
                        "cyclonedx-export: Extend feature switch A")
    sb._git("push", "-q", "origin", "pr179", cwd=sb.clone)
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    sb._commit(sb.clone, "conf/distro-note.inc", b'NOTE = "unrelated"\n',
               "cyclonedx-export: Add feature switch A")
    merged = sb._git("merge", "-q", "--squash", "pr179", cwd=sb.clone)
    assert merged.returncode == 0, merged.stderr
    squash = sb._commit(sb.clone, "classes/feature-a.inc", b'A = "1"\nB = "2"\n',
                        "cyclonedx-export: Extend feature switch A")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    sb.script_merged_pr(179, [first, second], merge=squash)

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    source = res.report["source"]
    assert source["commits"] == [{"id": squash,
                                 "subject": "cyclonedx-export: Extend "
                                 "feature switch A"}], source["commits"]
    assert source["collapsed"] == [first, second], source["collapsed"]
    assert source["resolution"] == "content", source["resolution"]

    target = _by_release(res.report)["scarthgap"]
    assert target["push"]["result"] == "pushed", target["push"]
    observed = sb.observe(target["branch"])
    listing = sb._git("ls-tree", "-r", "--name-only", observed,
                      cwd=sb.clone).stdout.split()
    assert "conf/distro-note.inc" not in listing, (
        "the neighbouring development commit came along on the branch")


LOGO = "docs/logo.png"


def logo(seed):
    """Deterministic bytes git classifies as binary: a NUL in the first block
    is what makes it binary, not the ``.png`` suffix."""
    return b"\x89PNG\r\n\x1a\n" + bytes((0, seed * 7 % 251) * 256)


def test_a_maintainers_diff_settings_do_not_decide_the_landed_set(tmp_path):
    """What a pull request landed as cannot depend on how git decorates a diff.

    ``color.ui = always`` puts escape bytes into the hunks, an external diff
    driver replaces the patch with nothing at all, and a textconv filter
    rewrites the lines the patch applies against.  Any of them in the
    maintainer's own configuration would turn a resolvable pull request into an
    unresolvable one, in the middle of their working clone."""
    sb = Sandbox(tmp_path / "sb")
    sb._git("config", "color.ui", "always", cwd=sb.clone)
    sb._git("config", "diff.external", "/usr/bin/true", cwd=sb.clone)
    sb._git("config", "diff.binary.type", "textconv", cwd=sb.clone)
    sb._git("config", "diff.binary.textconv", "cat", cwd=sb.clone)
    squash, reviewed = sb.add_merged_pr(179, squash=True)

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    source = res.report["source"]
    assert [c["id"] for c in source["commits"]] == [squash], source["commits"]
    assert source["collapsed"] == reviewed, source["collapsed"]
    assert source["resolution"] == "content", source["resolution"]
    target = _by_release(res.report)["scarthgap"]
    assert target["push"]["result"] == "pushed", target["push"]
    assert f"backport/{squash[:7]}-scarthgap" in set(sb.remote_branches())


def test_a_history_is_the_change_only_if_the_patch_reproduces_it(tmp_path):
    """The rule under every landed-set decision, stated directly.

    Reproducing the result tree is git's own answer to "is this the same
    change": a patch that applies to the base and yields the landed tree is the
    change, replayed by a rebase onto other work or not.  Rendered diffs are not
    that answer: their blob ids and line numbers reject a clean replay, and
    their ``Binary files differ`` line accepts two edits that moved different
    bytes."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("backport_engine", ENGINE)
    engine = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(engine)
    probe = engine.Backport.__new__(engine.Backport)
    sb = Sandbox(tmp_path / "sb")
    probe.git_cwd = str(sb.clone)
    base = sb.add_dev_commit(subject="docs: Add the logo", path=LOGO,
                             content=logo(1), trailers=("+semver: feature",))
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    sb._git("checkout", "-q", "-b", "logo-a", base, cwd=sb.clone)
    moved = sb._commit(sb.clone, LOGO, logo(2), "docs: Refresh the logo")
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    sb._commit(sb.clone, "docs/notes.md", b"first note\n", "docs: Add notes")
    tip = sb.rev_parse("main")
    # development moved on, and the pull request was replayed onto it
    sb._git("checkout", "-q", "-b", "replayed", "main", cwd=sb.clone)
    assert sb._git("cherry-pick", "--no-gpg-sign", moved,
                   cwd=sb.clone).returncode == 0
    replayed = sb.rev_parse("HEAD")
    # the same replay of a different edit to the same binary file
    sb._git("checkout", "-q", "-b", "other", base, cwd=sb.clone)
    differently = sb._commit(sb.clone, LOGO, logo(3), "docs: Refresh the logo")
    sb._git("checkout", "-q", "-b", "other-replayed", tip, cwd=sb.clone)
    assert sb._git("cherry-pick", "--no-gpg-sign", differently,
                   cwd=sb.clone).returncode == 0
    other_replayed = sb.rev_parse("HEAD")

    assert probe.applies_exactly(tip, f"{moved}^", moved, replayed), (
        "a change replayed onto other development work is still that change")
    assert not probe.applies_exactly(tip, f"{moved}^", moved, other_replayed), (
        "an edit that moved different bytes is not the same change, whatever "
        "the diff text says about it")


def test_two_edits_to_a_binary_file_are_never_the_same_change(tmp_path):
    """Binary content is invisible in diff text, so text decides nothing.

    A two-commit pull request moved the logo and added a document.  Development
    had already moved the same logo elsewhere in the meantime, and the history
    that landed carries *that* move under the pull request's own subject lines.
    A diff of a binary file says only "Binary files differ", so a comparison of
    diff text calls the landed pair the reviewed change and publishes a logo the
    pull request never made.  Applying the reviewed patch to the landed history
    either reproduces its tree or it does not, and here it does not: the patch
    needs the logo the pull request started from."""
    sb = Sandbox(tmp_path / "sb")
    added = sb.add_dev_commit(subject="docs: Add the logo", path=LOGO,
                              content=logo(1), trailers=("+semver: feature",))
    sb.cherry_pick_onto("scarthgap", added)
    sb._git("checkout", "-qb", "pr179", added, cwd=sb.clone)
    first = sb._commit(sb.clone, LOGO, logo(2), "docs: Refresh the logo",
                       ("+semver: patch",))
    second = sb._commit(sb.clone, "docs/logo-notes.md",
                        b"why the logo moved\n",
                        "docs: Note the logo change")
    sb._git("checkout", "-q", "main", cwd=sb.clone)
    # development moved the same file elsewhere, and what landed under the pull
    # request's subjects carries that move instead of the reviewed one
    moved_on = sb._commit(sb.clone, LOGO, logo(5),
                          "docs: Retire the old brand mark")
    sb.cherry_pick_onto("scarthgap", moved_on)
    sb._commit(sb.clone, LOGO, logo(3), "docs: Refresh the logo")
    landed = sb._commit(sb.clone, "docs/logo-notes.md",
                        b"why the logo moved\n", "docs: Note the logo change")
    sb._git("push", "-q", "origin", "main", cwd=sb.clone)
    sb.script_merged_pr(179, [first, second], merge=landed)
    release_logo = sb.rev_parse(f"origin/scarthgap:{LOGO}")

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 2, (res.report, res.stderr)
    assert res.report["status"] == "stopped", res.report
    assert not _backport_branches(sb), (
        "the landed pair carries a different logo than the reviewed one; a "
        "branch would publish that logo as the pull request's own")
    assert sb.rev_parse(f"origin/scarthgap:{LOGO}") == release_logo, (
        "the release branch is untouched; nothing was invented for it")
