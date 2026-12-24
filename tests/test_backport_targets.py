# SPDX-License-Identifier: MIT
"""Target selection, equivalence and missing-branch tests (ticket #189).

Same seam as ``test_backport_workflow``: the engine CLI as a subprocess
against the disposable repositories from ``backport_sandbox``.  Every
assertion observes branches, commits, pushed refs, recorded ``gh``
argv, or the JSON report - never the wording of SKILL.md - and nothing
here touches the network.
"""
from backport_sandbox import (ADAPTER, RELEASE_ROWS, RENDERER,
                              RENDERER_CONTENT, Sandbox)


# --- explicit subsets ----------------------------------------------------------


def test_requested_subset_is_honoured_and_the_rest_are_reported(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("targets", "--target", "scarthgap")
    assert res.returncode == 0, res.stderr
    rep = res.report
    assert [t["release"] for t in rep["targets"]] == ["scarthgap"]
    excluded = {e["release"]: e["reason"] for e in rep["excluded"]}
    assert {"blacksail", "wrynose"} <= set(excluded), excluded
    assert all(reason for reason in excluded.values()), (
        "every non-selected release needs a stated reason")
    assert rep["missing"] == []
    assert set(sb.remote_branches()) == {
        "main", "scarthgap", "wrynose", "blacksail"}, (
        "selecting targets must not touch the repository")

    res = sb.run("run", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 0, res.stderr
    rep = res.report
    assert rep["status"] == "complete", rep
    assert {t["release"] for t in rep["targets"]} == {"scarthgap"}
    assert {"blacksail", "wrynose"} <= {
        e["release"] for e in rep["excluded"]}
    remote = set(sb.remote_branches())
    assert f"backport/{short}-scarthgap" in remote
    assert not [b for b in remote if b.startswith(f"backport/{short}-")
                and not b.endswith("-scarthgap")], (
        "an excluded release must not get a backport branch")
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert [c[c.index("--base") + 1] for c in created] == ["scarthgap"]


def test_active_development_is_never_a_backport_target(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()

    res = sb.run("targets", "--target", "scarthgap", "--target", "garburn")
    assert res.returncode == 0, res.stderr
    rep = res.report
    assert {t["release"] for t in rep["targets"]} == {"scarthgap"}
    excluded = {e["release"]: e["reason"] for e in rep["excluded"]}
    assert "garburn" in excluded and "development" in excluded["garburn"].lower()
    assert "garburn" not in {m["release"] for m in rep["missing"]}, (
        "a series the table maps to the development branch is excluded, "
        "not reported as a missing branch")


# --- end-of-life series ---------------------------------------------------------


def test_end_of_life_release_is_a_target_only_when_requested(tmp_path):
    sb = Sandbox(tmp_path / "sb",
                 releases=("scarthgap", "wrynose", "blacksail", "whinlatter"))
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("run", "--source", sha)
    assert res.returncode == 0, res.stderr
    rep = res.report
    assert "whinlatter" not in {t["release"] for t in rep["targets"]}, (
        "an EOL series is never a default target, wherever the page lists it")
    assert rep["excluded"] == [] and rep["missing"] == [], (
        "a series listed only in the Previous Release Series section is "
        "neither silently targeted, excluded, nor demanded by a run that "
        "never asked for it")
    assert not [b for b in sb.remote_branches() if b.endswith("-whinlatter")]

    eol_sha = sb.add_dev_commit(subject="cyclonedx-export: Add a naming knob",
                                path="classes/naming.inc",
                                content=b'OUTPUT_NAME ??= "sbom"\n')
    eol_short = eol_sha[:7]
    res = sb.run("run", "--source", eol_sha, "--target", "scarthgap",
                 "--include-eol", "whinlatter")
    assert res.returncode == 0, res.stderr
    rep = res.report
    by_release = {t["release"]: t for t in rep["targets"]}
    assert set(by_release) == {"scarthgap", "whinlatter"}
    whinlatter = by_release["whinlatter"]
    assert "eol" in whinlatter["status_text"].lower(), (
        "an included EOL target must still report its real status")
    assert "apr" in whinlatter["status_text"].lower(), (
        "the status comes from the page's row for it, not a stub")
    assert "whinlatter" not in {r["release"]
                                for r in rep["release_table"]["series"]}, (
        "a previous-section series never appears among the current rows; "
        "the current section alone decides what is supported")
    assert "whinlatter" not in {e["release"] for e in rep["excluded"]}, (
        "an explicitly requested EOL series is a target, not an exclusion")
    remote = set(sb.remote_branches())
    assert f"backport/{eol_short}-whinlatter" in remote
    assert f"backport/{short}-whinlatter" not in remote, (
        "the earlier run without --include-eol must not be retro-extended")
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert any(c[:2] == ["pr", "create"]
               and c[c.index("--base") + 1] == "whinlatter"
               and c[c.index("--head") + 1] == f"backport/{eol_short}-whinlatter"
               for c in created)


def test_requesting_an_unrequested_end_of_life_series_explains_the_flag(
        tmp_path):
    sb = Sandbox(tmp_path / "sb",
                 releases=("scarthgap", "wrynose", "blacksail", "whinlatter"))
    res = sb.run("targets", "--target", "whinlatter")
    assert res.returncode == 0, res.stderr
    rep = res.report
    assert rep["targets"] == [] or all(
        t["release"] != "whinlatter" for t in rep["targets"])
    excluded = {e["release"]: e["reason"] for e in rep["excluded"]}
    assert "whinlatter" in excluded
    assert "--include-eol" in excluded["whinlatter"]
    assert rep["missing"] == [], (
        "a series that exists but is end-of-life is excluded, not missing")


def test_end_of_life_codename_absent_from_the_table_is_missing(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    res = sb.run("targets", "--include-eol", "langdale")
    rep = res.report
    assert res.returncode == 1, rep
    assert rep["status"] == "incomplete", rep
    missing = {m["release"]: m["reason"] for m in rep["missing"]}
    assert set(missing) == {"langdale"}, missing
    assert "release table" in missing["langdale"], (
        "--include-eol must not invent a target the live table does not list")
    assert {t["release"] for t in rep["targets"]} == {
        "scarthgap", "wrynose", "blacksail"}

    res = sb.run("targets", "--target", "teapot")
    rep = res.report
    assert res.returncode == 1, rep
    assert {m["release"] for m in rep["missing"]} == {"teapot"}
    assert rep["targets"] == []
    assert {e["release"] for e in rep["excluded"]} == {
        "blacksail", "wrynose", "scarthgap"}


# --- explicit EOL requests answered from the page's other sections ---------------


def test_include_eol_resolves_a_previous_section_codename(tmp_path):
    """The live page lists Whinlatter-style series under Previous Release
    Series; ``--include-eol`` must resolve them there - reported with their
    real end-of-life status - instead of answering ``missing``.  The current
    section still decides everything that is supported."""
    sb = Sandbox(tmp_path / "sb",
                 releases=("scarthgap", "wrynose", "blacksail", "whinlatter"))
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--include-eol", "whinlatter")
    assert res.returncode == 0, (res.report, res.stderr)
    rep = res.report
    assert rep["release_table"]["status"] == "ok"
    by_release = {t["release"]: t for t in rep["targets"]}
    assert set(by_release) == {"scarthgap", "whinlatter"}
    whinlatter = by_release["whinlatter"]
    assert "eol" in whinlatter["status_text"].lower(), (
        "the resolved target keeps the page's end-of-life wording")
    assert "apr" in whinlatter["status_text"].lower()
    assert whinlatter["push"]["result"] == "pushed"
    assert f"backport/{short}-whinlatter" in set(sb.remote_branches())
    assert "whinlatter" not in {r["release"]
                                for r in rep["release_table"]["series"]}, (
        "resolving it for this one request does not make it a current row")

    # the Markdown rendering resolves it the same way
    table = sb.write_release_table(fmt="markdown")
    res = sb.run("targets", "--include-eol", "whinlatter", release_table=table)
    assert res.returncode == 0, res.stderr
    assert "whinlatter" in {t["release"] for t in res.report["targets"]}


def test_previous_section_is_never_a_substitute_for_the_current_one(tmp_path):
    """The rejection side of previous-section resolution.

    A previous-series name is not a target unless ``--include-eol`` asks for
    it; named bare it is excluded with the flag that would request it; and a
    page whose current section cannot be read still stops the run even when
    the requested name sits readable in the previous one."""
    sb = Sandbox(tmp_path / "sb",
                 releases=("scarthgap", "wrynose", "blacksail", "whinlatter"))
    sha = sb.add_dev_commit()

    res = sb.run("targets", "--target", "whinlatter")
    rep = res.report
    assert res.returncode == 0, rep
    assert all(t["release"] != "whinlatter" for t in rep["targets"])
    excluded = {e["release"]: e["reason"] for e in rep["excluded"]}
    assert "whinlatter" in excluded and "--include-eol" in excluded["whinlatter"]
    assert rep["missing"] == [], (
        "a previous-section series that exists is excluded with the flag "
        "that would ask for it, not reported missing")

    broken = sb.root / "broken-current.html"
    broken.write_text(
        "<html><body>"
        '<h2 id="current">Current Release Series</h2>'
        "<table><tr><th>Codename</th><th>Status</th></tr>"
        "<tr><td>Blacksail</td><td>TBA</td></tr></table>"
        "<h2>Previous Release Series</h2><table>"
        "<tr><th>Codename</th><th>Series Version</th><th>Status</th></tr>"
        "<tr><td>Whinlatter</td><td>5.1</td><td>EOL in Apr. 2026</td></tr>"
        "</table></body></html>\n")
    res = sb.run("run", "--source", sha, "--include-eol", "whinlatter",
                 release_table=broken)
    assert res.returncode == 2, (res.report, res.stderr)
    assert res.report["status"] == "stopped"
    assert res.report["release_table"]["status"] == "unparseable"
    assert res.report["targets"] == [], (
        "an unreadable current section is never patched over with the "
        "previous one, not even for an explicitly requested EOL series")


# --- equivalence: history and content -------------------------------------------


def test_squash_backported_change_is_recognised_and_never_duplicated(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    merge, (first, second) = sb.add_merged_pr(179)
    short = first[:7]
    # wrynose already carries the same bytes as one squash commit: different
    # oids and a different patch than either development commit
    seeded = sb.squash_backport_onto(
        "wrynose", "classes/feature-a.inc", b'A = "1"\nB = "2"\n',
        "cyclonedx-export: Add feature switches (squash-merged)")

    res = sb.run("run", "--source", "#179")
    rep = res.report
    assert res.returncode == 1, rep
    assert rep["status"] == "incomplete", (
        "a skipped equivalent target is reported, not silently complete")
    wrynose = next(t for t in rep["targets"] if t["release"] == "wrynose")
    assert wrynose["decision"] == "already-backported", wrynose
    assert wrynose["equivalence"] == {
        **wrynose["equivalence"], "checked": True, "equivalent": True}
    assert "classes/feature-a.inc" in wrynose["equivalence"]["evidence"], (
        "the evidence must name what was compared")
    assert wrynose["branch"] is None and wrynose["commit"] is None
    assert wrynose["worktree"] is None
    assert wrynose["push"]["result"] == "not-attempted"
    assert wrynose["pull_request"]["result"] == "not-attempted"

    remote = set(sb.remote_branches())
    assert not any(b.endswith("-wrynose") for b in remote), (
        "an equivalent change must never produce a duplicate branch")
    assert sb.remote_head("wrynose") == seeded, (
        "the release branch must be left exactly as found")
    assert not (sb.clone / ".backport" / f"{short}-wrynose").exists()
    for release in ("scarthgap", "blacksail"):
        assert f"backport/{short}-{release}" in remote, (
            "the other releases are processed independently")
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert sorted(c[c.index("--base") + 1] for c in created) == [
        "blacksail", "scarthgap"]


def test_cleanly_cherry_picked_change_is_recognised_as_already_backported(
        tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    seeded = sb.cherry_pick_onto("scarthgap", sha)
    short = sha[:7]

    res = sb.run("run", "--source", sha)
    rep = res.report
    assert res.returncode == 1, rep
    scarthgap = next(t for t in rep["targets"] if t["release"] == "scarthgap")
    assert scarthgap["decision"] == "already-backported", scarthgap
    assert scarthgap["equivalence"]["equivalent"] is True
    remote = set(sb.remote_branches())
    assert not any(b.endswith("-scarthgap") for b in remote)
    assert sb.remote_head("scarthgap") == seeded
    assert f"backport/{short}-wrynose" in remote


def test_a_reverted_backport_is_backported_again(tmp_path):
    """Content that was undone is not the change being present.

    A release that received the change, then reverted it, still holds both
    commits in its history, but its files no longer say what development's do,
    so it needs the backport for real.  Equivalence is that content
    comparison - the only one the engine keeps - so the reverted series is a
    target again."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    picked = sb.cherry_pick_onto("scarthgap", sha)
    sb.revert_on("scarthgap", picked)
    scarthgap_tip = sb.remote_head("scarthgap")

    res = sb.run("run", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    assert res.report["status"] == "complete", res.report["reason"]
    scarthgap = next(t for t in res.report["targets"]
                     if t["release"] == "scarthgap")
    assert scarthgap["decision"] != "already-backported", (
        "a reverted backport is not already backported")
    assert scarthgap["equivalence"]["equivalent"] is False
    evidence = scarthgap["equivalence"]["evidence"]
    assert "different content" in evidence, evidence
    assert "git cherry" not in evidence and "patch-equivalent" not in evidence, (
        f"equivalence is the content comparison alone: {evidence}")
    branch = f"backport/{short}-scarthgap"
    assert branch in set(sb.remote_branches())
    sb._git("fetch", "-q", "origin", f"+refs/heads/{branch}:refs/tags/obs-rev",
            cwd=sb.clone)
    assert sb.show("refs/tags/obs-rev", "classes/extra-components.inc") == (
        b'OPTIONAL_COMPONENTS ??= ""\n'), (
        "the reverted content has to arrive again")
    assert sb._git("merge-base", "--is-ancestor", scarthgap_tip,
                   "refs/tags/obs-rev", cwd=sb.clone).returncode == 0, (
        "the branch continues the current tip, revert and all")


def test_an_intact_backport_in_a_later_edited_file_stops_for_a_human(tmp_path):
    """A file that no longer matches byte for byte is git's question, not ours.

    Round 5 deleted the line-set corroboration that used to call this
    equivalent: what the change's own lines do somewhere in the release's file
    is an inference about history, and it was wrong often enough to stop being
    a rule.  The honest pair is an empty pick or a conflict; a squash-landed
    new file the release then edited is the second one, and the run says so."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    sb.squash_backport_onto(
        "wrynose", "classes/extra-components.inc",
        b'OPTIONAL_COMPONENTS ??= ""\n',
        "cyclonedx-export: Add optional components (squash-merged)")
    seeded = sb.squash_backport_onto(
        "wrynose", "classes/extra-components.inc",
        b'OPTIONAL_COMPONENTS ??= ""\n# a release-local note, added later\n',
        "docs: note the release-local knob")

    res = sb.run("run", "--source", sha, "--target", "wrynose")
    rep = res.report
    wrynose = next(t for t in rep["targets"] if t["release"] == "wrynose")
    assert wrynose["equivalence"]["equivalent"] is False, (
        "the blobs differ, so nothing may claim the release is done")
    assert "conflict" in wrynose["reason"].lower(), wrynose["reason"]
    assert res.returncode == 1, (rep, res.stderr)
    assert not [b for b in sb.remote_branches() if b.endswith("-wrynose")], (
        "a conflict stops for a human; it is never resolved by an inference")
    assert sb.remote_head("wrynose") == seeded, (
        "the release stays exactly as found")


def test_a_release_with_other_content_is_not_declared_equivalent(tmp_path):
    """The rejection side of the content rule: a file the release filled with
    a content of its own does not *hold* the change, and the change must
    still land there."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    sb.squash_backport_onto(
        "wrynose", "classes/extra-components.inc",
        b'OPTIONAL_COMPONENTS = "a different knob entirely"\n',
        "cyclonedx-export: A knob this release chose differently")

    res = sb.run("run", "--source", sha, "--target", "wrynose")
    wrynose = next(t for t in res.report["targets"]
                   if t["release"] == "wrynose")
    assert wrynose["decision"] != "already-backported", (
        "a file with other content is not the change, wherever its lines "
        "happen to appear")
    assert wrynose["equivalence"]["equivalent"] is False


# --- missing release branches ---------------------------------------------------


def test_missing_release_branch_is_reported_and_others_still_run(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    short = sha[:7]
    # a stale local branch for a series the remote does not have
    sb._git("branch", "dunfell", sb.rev_parse("main"), cwd=sb.clone)
    table = sb.write_release_table(rows=[*RELEASE_ROWS,
                                         ("Dunfell", "3.1", "LTS until Dec. 2026")])

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--target", "dunfell", "--target", "nonesuch",
                 release_table=table)
    rep = res.report
    assert res.returncode == 1, rep
    assert rep["status"] == "incomplete", rep
    missing = {m["release"]: m["reason"] for m in rep["missing"]}
    assert set(missing) == {"dunfell", "nonesuch"}, missing
    assert "remote" in missing["dunfell"], (
        "a series the table lists needs its missing branch named as such")
    assert "release table" in missing["nonesuch"], (
        "a codename the table does not list is missing for that reason")
    assert [m["release"] for m in rep["missing"]].count("dunfell") == 1, (
        "a missing release is reported once, not once per phase")
    dunfell = next(t for t in rep["targets"] if t["release"] == "dunfell")
    assert dunfell["decision"] == "missing-branch"
    assert dunfell["push"]["result"] == "not-attempted"
    remote = set(sb.remote_branches())
    assert "dunfell" not in remote, "a missing release branch is never created"
    assert not [b for b in remote if b.endswith("-dunfell")]
    assert f"backport/{short}-scarthgap" in remote, (
        "the independent target is still processed and reported")
    scarthgap = next(t for t in rep["targets"] if t["release"] == "scarthgap")
    assert scarthgap["push"]["result"] == "pushed"
    assert scarthgap["pull_request"]["result"] == "created"
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert [c[c.index("--base") + 1] for c in created] == ["scarthgap"]
    local = sb._git("for-each-ref", "--format=%(refname:short)",
                        "refs/heads", cwd=sb.clone).stdout.split()
    assert "dunfell" in local and not any(
        b.startswith(f"backport/{short}-dunfell") for b in local), (
        "the stale local branch must survive untouched, and no "
        "backport branch may be based on it")


# --- the directed run, end to end ----------------------------------------------


def test_directed_run_reports_subset_eol_equivalence_and_missing(tmp_path):
    """One run asked for a subset, an explicit EOL series, and hits both an
    already-backported release and a release whose branch does not exist."""
    sb = Sandbox(tmp_path / "sb",
                 releases=("scarthgap", "wrynose", "blacksail", "whinlatter"))
    merge, (first, second) = sb.add_merged_pr(179)
    short = first[:7]
    seeded = sb.squash_backport_onto(
        "wrynose", "classes/feature-a.inc", b'A = "1"\nB = "2"\n',
        "cyclonedx-export: Add feature switches (squash-merged)")
    sb._git("branch", "dunfell", sb.rev_parse("main"), cwd=sb.clone)
    table = sb.write_release_table(rows=[*RELEASE_ROWS,
                                         ("Dunfell", "3.1", "LTS until Dec. 2026")])

    res = sb.run("run", "--source", "#179", "--target", "scarthgap",
                 "--target", "wrynose", "--target", "dunfell",
                 "--include-eol", "whinlatter", release_table=table)
    rep = res.report
    assert res.returncode == 1, rep
    assert rep["status"] == "incomplete", rep
    assert rep["release_table"]["status"] == "ok"
    by_release = {t["release"]: t for t in rep["targets"]}
    assert set(by_release) == {"scarthgap", "wrynose", "dunfell", "whinlatter"}

    assert "blacksail" in {e["release"] for e in rep["excluded"]}, (
        "the release nobody asked for is reported as excluded")
    assert "whinlatter" not in {e["release"] for e in rep["excluded"]}, (
        "the explicitly requested EOL series is a target")
    assert {m["release"] for m in rep["missing"]} == {"dunfell"}

    # the processed targets: subset member and the requested EOL series
    remote = set(sb.remote_branches())
    assert {t["release"] for t in rep["targets"]
            if t["push"]["result"] == "pushed"} == {"scarthgap", "whinlatter"}
    for release in ("scarthgap", "whinlatter"):
        branch = f"backport/{short}-{release}"
        assert branch in remote
        sb._git("fetch", "-q", "origin",
                f"+refs/heads/{branch}:refs/tags/obs-{release}", cwd=sb.clone)
        assert sb.show(f"obs-{release}", "classes/feature-a.inc") \
            == b'A = "1"\nB = "2"\n'
        assert f"(cherry picked from commit {first})" in _commit_message(
            sb, f"obs-{release}^")
        assert f"(cherry picked from commit {second})" in _commit_message(
            sb, f"obs-{release}")
        assert sb.show(f"obs-{release}", RENDERER) == RENDERER_CONTENT, (
            "the shared renderer stays byte-identical to development")
        assert sb.show(f"obs-{release}", ADAPTER).startswith(
            f"# {release} release configuration\n".encode()), (
            "release-local configuration is preserved")
        assert by_release[release]["renderer"]["identical"] is True
    assert "eol" in by_release["whinlatter"]["status_text"].lower(), (
        "an included EOL target still reports its real status")

    # the equivalent release: reported, skipped, untouched
    wrynose = by_release["wrynose"]
    assert wrynose["decision"] == "already-backported", wrynose
    assert wrynose["equivalence"]["checked"] is True
    assert wrynose["equivalence"]["equivalent"] is True
    assert "classes/feature-a.inc" in wrynose["equivalence"]["evidence"]
    assert wrynose["branch"] is None and wrynose["commit"] is None
    assert not (sb.clone / ".backport" / f"{short}-wrynose").exists()
    assert not [b for b in remote if b.endswith("-wrynose")]
    assert sb.remote_head("wrynose") == seeded

    # the missing release: named, never created, others unaffected
    assert by_release["dunfell"]["decision"] == "missing-branch"
    assert "dunfell" not in remote
    local = sb._git("for-each-ref", "--format=%(refname:short)", "refs/heads",
                    cwd=sb.clone).stdout.split()
    assert not [b for b in local if b.endswith("-dunfell")]

    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert sorted(c[c.index("--base") + 1] for c in created) == [
        "scarthgap", "whinlatter"]


def _commit_message(sb, rev, cwd=None):
    proc = sb._git("log", "-1", "--format=%B", rev, cwd=cwd or sb.clone)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


# --- round 3: table honesty, one target per release, patch equivalence ----------


def test_an_unlabelled_previous_series_table_never_reads_as_current(tmp_path):
    """A page fragment without section labels self-identifies or stops.

    Without headings, only the table's own rows tell the current series
    from a previous one: an Active Development row is the page's claim of
    currency.  An end-of-life-shaped table must stop the run, not quietly
    become the supported set."""
    sb = Sandbox(tmp_path / "sb")

    eol_only = sb.root / "eol-only.html"
    eol_only.write_text(
        "<html><body><table>"
        "<tr><th>Codename</th><th>Series Version</th><th>Status</th></tr>"
        "<tr><td>Whinlatter</td><td>5.1</td><td>EOL in Apr. 2026</td></tr>"
        "<tr><td>Mickledore</td><td>5.2</td><td>EOL in Nov. 2025</td></tr>"
        "</table></body></html>\n")
    res = sb.run("targets", release_table=eol_only)
    assert res.returncode == 2, (res.report, res.stderr)
    assert res.report["status"] == "stopped"
    assert res.report["targets"] == [], (
        "a previous-series table without a label is not the current series")

    md_eol = sb.root / "eol-only.md"
    md_eol.write_text(
        "| Codename | Series Version | Status |\n| --- | --- | --- |\n"
        "| Whinlatter | 5.1 | EOL in Apr. 2026 |\n")
    res = sb.run("targets", release_table=md_eol)
    assert res.returncode == 2, (res.report, res.stderr)
    assert res.report["targets"] == []

    current = sb.root / "current-plain.html"
    current.write_text(
        "<html><body><table>"
        "<tr><th>Codename</th><th>Series Version</th><th>Status</th></tr>"
        "<tr><td>Garburn</td><td>6.2</td><td>Active Development</td></tr>"
        "<tr><td>Wrynose</td><td>6.0</td><td>LTS until Apr. 2030</td></tr>"
        "</table></body></html>\n")
    res = sb.run("targets", release_table=current)
    assert res.returncode == 0, (res.report, res.stderr)
    assert [t["release"] for t in res.report["targets"]] == ["wrynose"], (
        "an unlabelled table that carries an Active Development row is "
        "current content and is read normally")


def test_an_eol_codename_named_twice_is_still_scheduled_once(tmp_path):
    """``--target whinlatter --include-eol whinlatter`` is one release.

    Naming the same series through both selectors must not create the
    target twice: one target, one branch, one push - the second
    publication of the same release could only fail or collide."""
    sb = Sandbox(tmp_path / "sb",
                 releases=("scarthgap", "wrynose", "blacksail", "whinlatter"))
    sha = sb.add_dev_commit()
    short = sha[:7]

    res = sb.run("run", "--source", sha, "--target", "whinlatter",
                 "--include-eol", "whinlatter")
    assert res.returncode == 0, (res.report, res.stderr)
    whinlatter = [t for t in res.report["targets"]
                  if t["release"] == "whinlatter"]
    assert len(whinlatter) == 1, (
        f"one named release is one target: {res.report['targets']}")
    assert whinlatter[0]["push"]["result"] == "pushed"
    branches = [b for b in sb.remote_branches() if b.startswith("backport/")]
    assert branches == [f"backport/{short}-whinlatter"]
    created = [c for c in sb.gh_calls() if c[:2] == ["pr", "create"]]
    assert len(created) == 1, "one release, one pull request"


def test_swapped_assignments_are_not_an_equivalent_backport(tmp_path):
    """Equivalence is the patch, not a bag of lines.

    A change that swaps two assignments adds and removes the same two
    lines; a line-set comparison calls them present in any order, and the
    release that only *looks* edited keeps the other effective value.  The
    change's own diff, reverse-applied against the tip's content, decides
    - order and multiplicity included."""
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

    # wrynose localized a line the patch uses as trailing context and
    # never took the swap: the patch does not reverse against it, but the
    # 3-way merge has both edits' say.  Calling that equivalent by line
    # sets ships wrynose with the wrong effective order.
    sb.squash_backport_onto(
        "wrynose", "classes/priority.inc",
        base.replace(b'T2 = "t"\n', b'T2 = "wrynose line"\n'),
        "cyclonedx-export: Localize the priority file (wrynose)")
    res = sb.run("run", "--source", change, "--target", "wrynose")
    wrynose = next(t for t in res.report["targets"]
                   if t["release"] == "wrynose")
    assert wrynose["decision"] != "already-backported", (
        "the same lines in the other order are not the same change")
    assert wrynose["push"]["result"] == "pushed", (res.report, res.stderr)
    ref = sb.observe(wrynose["branch"])
    assert sb.show(ref, "classes/priority.inc") == base.replace(
        b'HIGH = "fast"\nLOW = "slow"\n', b'LOW = "slow"\nHIGH = "fast"\n'
    ).replace(b'T2 = "t"\n', b'T2 = "wrynose line"\n'), (
        "the swap itself lands; the release-local line survives")

    # blacksail took the swap intact (and only added a note below the
    # patch's region): the patch reverses cleanly there, which is what
    # equivalence must rest on.
    sb.squash_backport_onto(
        "blacksail", "classes/priority.inc",
        base.replace(b'HIGH = "fast"\nLOW = "slow"\n',
                     b'LOW = "slow"\nHIGH = "fast"\n') + b'# note\n',
        "cyclonedx-export: Note the priority knobs (blacksail)")
    res = sb.run("run", "--source", change, "--target", "blacksail")
    blacksail = next(t for t in res.report["targets"]
                     if t["release"] == "blacksail")
    assert blacksail["decision"] == "already-backported", blacksail["reason"]
    assert not [b for b in sb.remote_branches() if b.endswith("-blacksail")]


def test_an_all_empty_cherry_pick_reports_already_applied_not_noop_branch(
        tmp_path):
    """An empty pick is evidence, not a commit.

    When every source commit picks empty, the release already holds the
    change in a form the history and content checks could not prove; the
    answer is ``already-backported`` with that evidence - never a prepared
    branch whose content equals the release tip, which publishing would
    turn into the duplicate an empty pick had just ruled out."""
    sb = Sandbox(tmp_path / "sb")
    merge, _ = sb.add_merged_pr(
        179, merge_resolution=("classes/merged-resolution.inc",
                               b'RESOLVED = "1"\n'))
    sb.squash_backport_onto("scarthgap", "classes/feature-a.inc",
                            b'A = "1"\nB = "2"\n',
                            "cyclonedx-export: Land the feature switches")
    sb.squash_backport_onto("scarthgap", "classes/merged-resolution.inc",
                            b'RESOLVED = "1"\n',
                            "cyclonedx-export: Land the resolution too")
    tip = sb.remote_head("scarthgap")

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = next(t for t in res.report["targets"]
                     if t["release"] == "scarthgap")
    assert scarthgap["decision"] == "already-backported", scarthgap["reason"]
    assert scarthgap["equivalence"]["equivalent"] is True
    assert "byte-identical" in scarthgap["equivalence"]["evidence"], (
        "the content comparison is what proves it here; the empty-pick path "
        "is reported in its own evidence: "
        + scarthgap["equivalence"]["evidence"])
    assert not [b for b in sb.remote_branches() if b.startswith("backport/")], (
        "a branch with no changes on it is never left behind, let alone "
        "published")
    assert sb.remote_head("scarthgap") == tip
