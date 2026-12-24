# SPDX-License-Identifier: MIT
"""Shared renderer parity: scope approval, development-first prerequisites and
pause/resume (#191).

The seam is the engine CLI again, driven as a subprocess against the
disposable repositories from ``backport_sandbox``.  ADR-0014 keeps
``lib/meta_cyclonedx.py`` byte-identical on every branch, so parity can only
ever be reached *from development*: either the renderer commits that are
already on development are imported - additional scope the maintainer has to
approve - or the missing shared behaviour is written on a development-based
prerequisite branch first, and the affected releases stay paused until that
commit has actually landed on development.  A release-only renderer edit is
never a finished backport, and nothing here touches the network.
"""
from backport_sandbox import (ADAPTER, ENGINE, RENDERER, RENDERER_CONTENT,
                              Sandbox)

OPTIONAL_INC = "classes/extra-components.inc"
OPTIONAL_CONTENT = b'LICENSE_METADATA ??= "full"\n'
#: The requested change: adapter wiring plus the renderer it needs.
FEATURE_RENDERER = RENDERER_CONTENT + (
    b"\ndef render_licenses(doc):\n    return []\n")
#: Unrelated renderer work that landed on development afterwards; byte parity
#: with development therefore needs it too, which widens the release scope.
LATER_RENDERER = FEATURE_RENDERER + b"\n# sort components by name\n"


def _observe(sb, branch):
    return sb.observe(branch)


def _commits(sb, release, ref):
    return sb.commits_on(release, ref)


def _by_release(report):
    return {target["release"]: target for target in report["targets"]}


def _backport_branches(sb):
    return [name for name in sb.remote_branches()
            if name.startswith("backport/")]


def _renderer_commits(target):
    return target["renderer"]["dev_only_commits"]


def _feature_with_later_renderer_work(sb):
    """The requested change plus unrelated renderer work already on
    development, so parity needs more than the change itself."""
    feature = sb.add_dev_change("cyclonedx-export: Export licence metadata",
                                {RENDERER: FEATURE_RENDERER,
                                 OPTIONAL_INC: OPTIONAL_CONTENT})
    later = sb.add_dev_commit(subject="meta_cyclonedx: Sort components by name",
                             path=RENDERER, content=LATER_RENDERER,
                             trailers=("+semver: patch",))
    return feature, later


# --- parity that needs renderer scope the maintainer must approve ----------------


def test_parity_needing_unapproved_renderer_commits_creates_nothing(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    feature, later = _feature_with_later_renderer_work(sb)
    tips = {release: sb.remote_head(release) for release in sb.releases}

    res = sb.run("run", "--source", feature)
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "incomplete"
    targets = _by_release(res.report)
    for release in sb.releases:
        target = targets[release]
        assert target["branch"] is None and target["worktree"] is None
        assert target["commit"] is None, "no half-parity branch may exist"
        assert target["renderer"]["identical"] is False
        assert _renderer_commits(target) == [{"id": later,
                                             "subject": "meta_cyclonedx: Sort "
                                             "components by name"}], (
            "the report must name the development commits parity needs")
        assert target["push"]["result"] == "not-attempted"
        assert target["pull_request"]["result"] == "not-attempted"
        assert "--approve-renderer-scope" in target["reason"], (
            "the report must say how to approve the extra scope")
    assert not _backport_branches(sb), (
        "an unapproved scope expansion may not create anything")
    for release in sb.releases:
        assert sb.remote_head(release) == tips[release], (
            f"{release}: the release branch is untouched")
    assert sb.remote_head("main") == sb.rev_parse("main")


def test_approved_renderer_scope_expansion_reaches_byte_parity(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    feature, later = _feature_with_later_renderer_work(sb)
    short = feature[:7]

    res = sb.run("run", "--source", feature, "--approve-renderer-scope")
    assert res.returncode == 0, res.stderr
    assert res.report["status"] == "complete"
    targets = _by_release(res.report)
    for release in sb.releases:
        target = targets[release]
        branch = f"backport/{short}-{release}"
        assert target["branch"] == branch
        assert branch in _backport_branches(sb)
        assert target["renderer"]["identical"] is True
        assert _renderer_commits(target) == [{"id": later,
                                             "subject": "meta_cyclonedx: Sort "
                                             "components by name"}], (
            "the approved extra scope stays visible as parity evidence")
        assert target["push"]["result"] == "pushed"

        ref = _observe(sb, branch)
        assert sb.show(ref, RENDERER) == LATER_RENDERER == sb.show(
            sb.rev_parse("main"), RENDERER), (
            "the renderer must be byte-identical with development")
        added = _commits(sb, release, ref)
        assert any("Sync the shared renderer" in item["subject"]
                   for item in added), (
            "the imported renderer work is its own reviewable commit")
        sync = [item for item in added
                if "Sync the shared renderer" in item["subject"]][0]
        assert later in sync["body"], (
            "the sync commit names the development commits it imports")
        assert "+semver:" in sync["body"]
        assert sb.show(ref, ADAPTER).startswith(
            f"# {release} release configuration\n".encode()), (
            "release-local adapter content survives the sync (ADR-0013)")


def test_renderer_bytes_inherited_from_unrelated_commits_are_reported_scope(
        tmp_path):
    """Byte parity can be reached by inheritance, and that is still scope.

    A release branch whose renderer already matches development because *other*
    development commits got it there holds shared work the requested change
    never included.  The report has to say which commits those are: presenting
    the target as simply "identical" hides imported scope (ADR-0014)."""
    sb = Sandbox(tmp_path / "sb")
    feature, later = _feature_with_later_renderer_work(sb)
    # scarthgap already carries the development renderer, but only because an
    # earlier sync took the unrelated renderer work along with the feature
    sb.squash_backport_onto("scarthgap", RENDERER, LATER_RENDERER,
                            "meta_cyclonedx: Sync the shared renderer with "
                            "development")
    adapter_only = sb.add_dev_commit(
        subject="cyclonedx-export: Export one more field",
        path="classes/one-more-field.inc",
        content=b'ONE_MORE_FIELD ??= "yes"\n')
    scarthgap_tip = sb.remote_head("scarthgap")

    res = sb.run("run", "--source", adapter_only, "--target", "scarthgap")
    assert res.returncode == 0, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["renderer"]["identical"] is True
    assert {"id": later, "subject": "meta_cyclonedx: Sort components by name"} \
        in _renderer_commits(scarthgap), (
        "the development-only commits the branch's parity rests on must be "
        "named, not folded into 'already identical'")
    ref = _observe(sb, scarthgap["branch"])
    assert sb.show(ref, RENDERER) == LATER_RENDERER == sb.show(
        sb.rev_parse("main"), RENDERER)
    added = _commits(sb, "scarthgap", ref)
    assert not any("Sync the shared renderer" in item["subject"]
                   for item in added), (
        "nothing new is imported for a parity that is already there")
    assert sb.remote_head("scarthgap") == scarthgap_tip


# --- a genuinely new shared behaviour goes to development first ----------------

#: Shared renderer behaviour the release needs and development does not have
#: yet: it has to be written on development first (ADR-0014).
SHARED_RENDERER = FEATURE_RENDERER + (
    b"\ndef render_licenses_legacy(doc):\n    return []\n")
MISSING_NAME = "CX_DEFAULT_LICENSE_METADATA"
#: Adapter wiring that reads a value older upstream layers lack, so the
#: release needs the legacy renderer path above.
LEGACY_CONTENT = f'LICENSE_METADATA ??= "${{{MISSING_NAME}}}"\n'.encode()
FALLBACK = f'{MISSING_NAME} ??= ""\n'.encode()


def _prerequisite_scenario(sb):
    """The requested change plus the shared prerequisite patch scarthgap
    needs; returns (source commit, prerequisite patch, dev tip before)."""
    source = sb.add_dev_change("cyclonedx-export: Export licence metadata",
                              {RENDERER: FEATURE_RENDERER,
                               OPTIONAL_INC: LEGACY_CONTENT})
    prereq = sb.dev_patch(RENDERER, SHARED_RENDERER,
                          name="shared-renderer.patch")
    return source, prereq, sb.rev_parse("main")


def test_a_new_shared_prerequisite_lands_on_development_and_pauses(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source, prereq, dev_tip = _prerequisite_scenario(sb)
    short = source[:7]
    branch = f"backport/{short}-renderer"
    tips = {release: sb.remote_head(release) for release in sb.releases}

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--target", "wrynose",
                 "--renderer-prerequisite", f"scarthgap={prereq}")
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "paused", res.report["reason"]

    prerequisite = res.report["prerequisite"]
    assert prerequisite["branch"] == branch
    assert prerequisite["merged"] is False
    assert prerequisite["blocking"] == ["scarthgap"]
    assert prerequisite["commit"] and prerequisite["worktree"]
    assert prerequisite["resume"] and branch in prerequisite["resume"]
    checks = {check["name"]: check for check in prerequisite["checks"]}
    assert checks["repository-checks"]["result"] == "passed"
    assert checks["yocto-acceptance-build"]["result"] == "not-run"

    # the prerequisite is its own local branch, cut from freshly fetched
    # development, carrying the shared renderer change
    assert sb.rev_parse(branch) == prerequisite["commit"]
    assert sb.rev_parse(f"{prerequisite['commit']}^") == dev_tip, (
        "the prerequisite is based on the fetched development tip")
    assert sb.show(prerequisite["commit"], RENDERER) == SHARED_RENDERER
    message = sb._git("log", "-1", "--format=%B", prerequisite["commit"],
                      cwd=sb.clone).stdout
    assert "scarthgap" in message and "+semver:" in message
    assert prerequisite["worktree"] in sb.worktree_paths()

    # the release that needs it waits: no branch, no worktree, no edit
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "paused", scarthgap["reason"]
    assert scarthgap["branch"] is None and scarthgap["worktree"] is None
    assert scarthgap["commit"] is None
    assert scarthgap["push"]["result"] == "not-attempted"
    assert "--resume-prerequisite" in scarthgap["reason"]
    assert branch in scarthgap["reason"]
    assert not [name for name in _backport_branches(sb)
                if name.endswith("-scarthgap")], (
        "a paused release gets no pushed branch")
    assert not any(name.endswith("-renderer") for name in sb.remote_branches()), (
        "the prerequisite stays local until the maintainer lands it")
    for release in sb.releases:
        assert sb.remote_head(release) == tips[release], (
            f"{release}: the release branch is untouched")
    assert sb.show(sb.remote_head("scarthgap"), RENDERER) == RENDERER_CONTENT, (
        "a paused release must not receive a release-only renderer edit")

    # a release that does not need the prerequisite keeps going
    wrynose = _by_release(res.report)["wrynose"]
    assert wrynose["push"]["result"] == "pushed"
    assert f"backport/{short}-wrynose" in _backport_branches(sb)


def test_resuming_after_the_prerequisite_landed_completes_the_release(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source, prereq, dev_tip = _prerequisite_scenario(sb)
    short = source[:7]
    branch = f"backport/{short}-renderer"
    paused = sb.run("run", "--source", source, "--target", "scarthgap",
                    "--renderer-prerequisite", f"scarthgap={prereq}")
    assert paused.returncode == 1, paused.stderr
    prerequisite_commit = paused.report["prerequisite"]["commit"]
    sb.write_layer_facts({"scarthgap": {
        "layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
        "missing": [{"name": MISSING_NAME, "provided-by": "oe-core >= 6.0",
                     "fallback": FALLBACK.decode().strip()}]}})
    adaptation = sb.release_patch("scarthgap", ADAPTER,
                                  sb.show(sb.remote_head("scarthgap"), ADAPTER)
                                  + FALLBACK,
                                  name="adapt-scarthgap.patch")
    sb.merge_into_development(branch)

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={adaptation}",
                 "--resume-prerequisite", branch)
    assert res.returncode == 0, (res.report, res.stderr)
    assert res.report["status"] == "complete"
    prerequisite = res.report["prerequisite"]
    assert prerequisite["merged"] is True, (
        "the merge into development was verified by refetching it")
    assert prerequisite["commit"] == prerequisite_commit
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "backport"
    assert scarthgap["branch"] == f"backport/{short}-scarthgap"
    assert scarthgap["renderer"]["identical"] is True
    assert _renderer_commits(scarthgap) == [
        {"id": prerequisite_commit,
         "subject": sb._git("log", "-1", "--format=%s", prerequisite_commit,
                            cwd=sb.clone).stdout.strip()}], (
        "the merged prerequisite is the renderer scope this branch took in")
    assert scarthgap["push"]["result"] == "pushed"

    ref = _observe(sb, scarthgap["branch"])
    assert sb.show(ref, RENDERER) == SHARED_RENDERER == sb.show(
        sb.rev_parse("main"), RENDERER), (
        "parity with development after the prerequisite landed")
    assert sb.show(ref, ADAPTER).startswith(
        b"# scarthgap release configuration\n"), (
        "release defaults preserved (ADR-0013)")
    checks = {check["name"]: check for check in scarthgap["checks"]}
    assert checks["release-local-defaults"]["result"] == "passed"


def test_the_printed_resume_command_survives_a_shell(tmp_path):
    """A resume command whose source is a pull request must be pasteable.

    ``--source #179`` unquoted is a shell comment from the ``#`` on: the
    printed command would resume nothing at all, so the ``#`` needs quoting."""
    import shlex
    sb = Sandbox(tmp_path / "sb")
    source = sb.add_dev_change("cyclonedx-export: Export licence metadata",
                              {RENDERER: FEATURE_RENDERER,
                               OPTIONAL_INC: LEGACY_CONTENT})
    sb.script_merged_pr(179, [source])
    prereq = sb.dev_patch(RENDERER, SHARED_RENDERER,
                          name="shared-renderer.patch")

    res = sb.run("run", "--source", "#179", "--target", "scarthgap",
                 "--renderer-prerequisite", f"scarthgap={prereq}")
    assert res.returncode == 1, (res.report, res.stderr)
    resume = res.report["prerequisite"]["resume"]
    assert "--source '#179'" in resume, (
        "an unquoted #179 is a shell comment, not a source reference")
    argv = shlex.split(resume.split("backport.py run", 1)[1])
    assert argv[argv.index("--source") + 1] == "#179", (
        "the printed command must select the whole pull request again")
    scarthgap = _by_release(res.report)["scarthgap"]
    assert "--source '#179'" in scarthgap["reason"], (
        "the target's own resume hint is pasteable too")


def test_resuming_before_the_prerequisite_landed_stays_paused(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source, prereq, dev_tip = _prerequisite_scenario(sb)
    short = source[:7]
    branch = f"backport/{short}-renderer"
    paused = sb.run("run", "--source", source, "--target", "scarthgap",
                    "--renderer-prerequisite", f"scarthgap={prereq}")
    prerequisite_commit = paused.report["prerequisite"]["commit"]
    worktrees = sb.worktree_paths()

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--resume-prerequisite", branch)
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "paused"
    assert res.report["prerequisite"]["merged"] is False
    assert res.report["prerequisite"]["commit"] == prerequisite_commit
    assert "not merged" in res.report["reason"]
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "paused"
    assert scarthgap["branch"] is None and scarthgap["commit"] is None
    assert "--resume-prerequisite" in scarthgap["reason"]
    assert not [name for name in _backport_branches(sb)
                if name.endswith("-scarthgap")]
    assert sb.rev_parse(branch) == prerequisite_commit, (
        "the prerequisite branch is not rebuilt or moved on a resume")
    assert sb.worktree_paths() == worktrees, (
        "a resume over an existing prerequisite creates no second worktree")
    assert sb.rev_parse("main") == dev_tip, "development is untouched"


def test_a_release_only_adapter_change_needs_no_prerequisite(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source = sb.add_dev_commit(
        subject="cyclonedx-export: Export licence metadata",
        path=OPTIONAL_INC, content=LEGACY_CONTENT)
    sb.write_layer_facts({"scarthgap": {
        "layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
        "missing": [{"name": MISSING_NAME, "provided-by": "oe-core >= 6.0",
                     "fallback": FALLBACK.decode().strip()}]}})
    adaptation = sb.release_patch("scarthgap", ADAPTER,
                                  sb.show(sb.remote_head("scarthgap"), ADAPTER)
                                  + FALLBACK,
                                  name="adapt-scarthgap.patch")

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={adaptation}")
    assert res.returncode == 0, (res.report, res.stderr)
    assert res.report["status"] == "complete"
    assert res.report["prerequisite"] is None, (
        "the renderer already supports this; no development work is needed")
    assert not [name for name in sb.remote_branches()
                if name.endswith("-renderer")]
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["renderer"]["identical"] is True
    assert _renderer_commits(scarthgap) == []
    assert scarthgap["adaptation"]["commit"]
    assert scarthgap["push"]["result"] == "pushed"
    checks = {check["name"]: check for check in scarthgap["checks"]}
    assert checks["release-local-defaults"]["result"] == "passed"
    ref = _observe(sb, scarthgap["branch"])
    assert sb.show(ref, RENDERER) == RENDERER_CONTENT == sb.show(
        sb.rev_parse("main"), RENDERER), (
        "the renderer was never touched (ADR-0014)")
    assert sb.show(ref, ADAPTER).startswith(
        b"# scarthgap release configuration\n"), (
        "release defaults preserved (ADR-0013)")


def test_an_approved_skip_syncs_the_renderer_it_needs(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source = sb.add_dev_change("cyclonedx-export: Export licence metadata",
                              {RENDERER: FEATURE_RENDERER,
                               OPTIONAL_INC: LEGACY_CONTENT})
    later = sb.add_dev_commit(subject="meta_cyclonedx: Sort components by name",
                             path=RENDERER, content=LATER_RENDERER,
                             trailers=("+semver: patch",))
    sb.write_layer_facts({"scarthgap": {
        "layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
        "missing": [{"name": MISSING_NAME, "provided-by": "oe-core >= 6.0"}]}})

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--decision", "scarthgap=skip", "--approve-renderer-scope")
    assert res.returncode == 0, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "skip"
    assert scarthgap["assessment"]["renderer_sync"].startswith("synced")
    assert _renderer_commits(scarthgap) == [
        {"id": later, "subject": "meta_cyclonedx: Sort components by name"}]
    assert scarthgap["renderer"]["identical"] is True
    assert scarthgap["push"]["result"] == "pushed"

    ref = _observe(sb, scarthgap["branch"])
    commits = _commits(sb, "scarthgap", ref)
    assert len(commits) == 1, commits
    assert "Sync the shared renderer" in commits[0]["subject"]
    assert later in commits[0]["body"]
    assert sb.show(ref, RENDERER) == LATER_RENDERER == sb.show(
        sb.rev_parse("main"), RENDERER)
    tree = sb._git("ls-tree", "--name-only", "-r", ref, cwd=sb.clone).stdout
    assert OPTIONAL_INC not in tree, (
        "a skipped feature stays unexposed even with the renderer synced")
    assert sb.show(ref, ADAPTER) == sb.show(sb.remote_head("scarthgap"),
                                            ADAPTER)


def test_a_prerequisite_patch_that_does_not_apply_creates_no_branch(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source, prereq, _ = _prerequisite_scenario(sb)
    # development moved on and rewrote the renderer the patch was authored
    # against; preparing the prerequisite must not leave a broken branch behind
    sb.add_dev_commit(subject="meta_cyclonedx: Rewrite the renderer",
                      path=RENDERER, content=b"def render(doc):\n    return {}\n",
                      trailers=("+semver: patch",))

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--renderer-prerequisite", f"scarthgap={prereq}")
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "incomplete"
    assert res.report["prerequisite"]["commit"] is None
    assert res.report["prerequisite"]["merged"] is False
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] != "paused", (
        "nothing exists to wait for, so this is not a pause")
    assert scarthgap["branch"] is None and scarthgap["commit"] is None
    branch = f"backport/{source[:7]}-renderer"
    assert sb._git("show-ref", "--verify", "--quiet",
                   f"refs/heads/{branch}", cwd=sb.clone).returncode != 0, (
        "the half-made prerequisite branch is cleaned up again")
    assert not (sb.clone / ".backport" / f"{source[:7]}-renderer").exists()


def test_a_release_that_already_has_the_change_is_not_paused(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source = sb.add_dev_change("cyclonedx-export: Export licence metadata",
                              {RENDERER: FEATURE_RENDERER,
                               OPTIONAL_INC: LEGACY_CONTENT})
    prereq = sb.dev_patch(RENDERER, SHARED_RENDERER,
                          name="shared-renderer.patch")
    tip = sb.cherry_pick_onto("scarthgap", source)

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--renderer-prerequisite", f"scarthgap={prereq}")
    assert res.returncode == 1, res.stderr
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "already-backported", scarthgap["reason"]
    assert scarthgap["equivalence"]["equivalent"] is True
    assert res.report["prerequisite"]["commit"] is None, (
        "nothing had to wait, so no prerequisite branch was made")
    branch = f"backport/{source[:7]}-renderer"
    assert sb._git("show-ref", "--verify", "--quiet", f"refs/heads/{branch}",
                   cwd=sb.clone).returncode != 0
    assert sb.remote_head("scarthgap") == tip, (
        "the release branch keeps the change it already had")


def test_a_prerequisite_ref_that_does_not_exist_stops_the_run(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source, _, _ = _prerequisite_scenario(sb)

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--resume-prerequisite", "backport/0000000-renderer")
    assert res.returncode == 2, res.stderr
    assert res.report["status"] == "stopped"
    assert "prerequisite" in res.report["reason"]
    assert not _backport_branches(sb)
    assert not [name for name in _backport_branches(sb)
                if name.endswith("-scarthgap")]


def test_an_adaptation_that_edits_the_renderer_is_not_a_backport(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    source = sb.add_dev_commit(
        subject="cyclonedx-export: Export licence metadata",
        path=OPTIONAL_INC, content=LEGACY_CONTENT)
    sb.write_layer_facts({"scarthgap": {
        "layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
        "missing": [{"name": MISSING_NAME, "provided-by": "oe-core >= 6.0",
                     "fallback": FALLBACK.decode().strip()}]}})
    renderer_edit = sb.release_patch("scarthgap", RENDERER, SHARED_RENDERER,
                                     name="renderer-on-release.patch")

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={renderer_edit}")
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "incomplete"
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["branch"] is None and scarthgap["commit"] is None, (
        "nothing may be created for a release-only renderer edit")
    assert "--renderer-prerequisite scarthgap=" in scarthgap["reason"]
    assert not _backport_branches(sb)
    assert sb.show(sb.remote_head("scarthgap"), RENDERER) == RENDERER_CONTENT


# --- round 3: the resume command names the resolved change -----------------------


def test_the_printed_resume_command_survives_a_development_advance(tmp_path):
    """``--source HEAD`` would not mean the same change tomorrow.

    A resume hint printed with the ref as typed selects whatever HEAD is
    when the maintainer pastes it; after development advanced that is a
    different change, and the paused backport is silently abandoned.  The
    command must name the resolved identity - the landed commit's oid or
    the pull-request ref - so it re-selects *this* change."""
    import shlex
    sb = Sandbox(tmp_path / "sb")
    source, prereq, _ = _prerequisite_scenario(sb)
    short = source[:7]

    res = sb.run("run", "--source", "HEAD", "--target", "scarthgap",
                 "--renderer-prerequisite", f"scarthgap={prereq}")
    assert res.returncode == 1, (res.report, res.stderr)
    resume = res.report["prerequisite"]["resume"]
    assert f"--source {source[:10]}" in resume, (
        "the printed command names the resolved commit, not the typed ref")
    assert "--source HEAD" not in resume
    assert "--target scarthgap" in resume, (
        "the printed command also names the release it resumes, so pasting "
        "it cannot start a backport of the other releases by accident")

    sb.add_dev_commit(subject="docs: expand the testing notes",
                      path="TESTING.md", content=b"# more notes\n",
                      trailers=("+semver: patch",))
    branch = res.report["prerequisite"]["branch"]
    sb.merge_into_development(branch)

    argv = shlex.split(resume.split("backport.py run", 1)[1])
    resumed = sb.run("run", *argv)
    assert resumed.returncode == 0, (resumed.report, resumed.stderr)
    scarthgap = _by_release(resumed.report)["scarthgap"]
    assert scarthgap["branch"] == f"backport/{short}-scarthgap", (
        "the printed command resumes this backport, not whatever HEAD "
        "became in the meantime")
    assert scarthgap["push"]["result"] == "pushed"


def test_resuming_carries_the_answers_to_a_dependency_gap(tmp_path):
    """A paused release keeps its gap decision but needs fresh scope approval.

    Forgetting the facts and the skip decision would publish the feature the
    maintainer declined. Replaying renderer scope approval could instead
    publish renderer work that landed while the backport was paused and that
    the maintainer has not yet seen."""
    import shlex
    sb = Sandbox(tmp_path / "sb")
    source, prereq, _ = _prerequisite_scenario(sb)
    facts = sb.write_layer_facts({"scarthgap": {
        "layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
        "missing": [{"name": MISSING_NAME, "provided-by": "oe-core >= 6.0"}]}})

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--renderer-prerequisite", f"scarthgap={prereq}",
                 "--layer-facts", facts, "--decision", "scarthgap=skip",
                 "--approve-renderer-scope", layer_facts=None)
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "paused", res.report["reason"]
    prerequisite = res.report["prerequisite"]
    prose, command = prerequisite["resume"].splitlines()
    assert "--decision scarthgap=skip" in command
    assert f"--layer-facts {shlex.quote(str(facts))}" in command
    argv = shlex.split(command)[1:]
    assert "--approve-renderer-scope" not in argv, (
        "a renderer scope approval is not an answer about this change, so it "
        "must not be replayed in the maintainer's place")
    assert "Renderer scope approval is not carried over" in prose, prose
    assert "--approve-renderer-scope" in prose, prose

    sb.merge_into_development(prerequisite["branch"])
    later = sb.add_dev_commit(
        subject="meta_cyclonedx: Sort components by name", path=RENDERER,
        content=SHARED_RENDERER + b"\n# sort components by name\n",
        trailers=("+semver: patch",))

    stopped = sb.run(*argv, layer_facts=None)
    assert stopped.returncode == 1, (stopped.report, stopped.stderr)
    assert stopped.report["status"] == "incomplete"
    blocked = _by_release(stopped.report)["scarthgap"]
    assert blocked["decision"] == "skip"
    assert blocked["branch"] is None
    assert "--approve-renderer-scope" in blocked["reason"]
    assert later in {commit["id"] for commit in _renderer_commits(blocked)}
    assert blocked["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb)

    resumed = sb.run(*argv, "--approve-renderer-scope", layer_facts=None)
    assert resumed.returncode == 0, (resumed.report, resumed.stderr)
    scarthgap = _by_release(resumed.report)["scarthgap"]
    assert scarthgap["decision"] == "skip", scarthgap
    assert scarthgap["assessment"]["renderer_sync"].startswith("synced"), (
        scarthgap["assessment"])
    ref = _observe(sb, scarthgap["branch"])
    commits = _commits(sb, "scarthgap", ref)
    assert len(commits) == 1, commits
    assert "Sync the shared renderer" in commits[0]["subject"]
    assert sb.show(ref, RENDERER) == sb.show(later, RENDERER)
    tree = sb._git("ls-tree", "--name-only", "-r", ref, cwd=sb.clone).stdout
    assert OPTIONAL_INC not in tree.split(), (
        "the feature the release skipped must not be wired in on resume")
    assert sb.show(ref, ADAPTER) == sb.show(sb.remote_head("scarthgap"),
                                            ADAPTER)
    assert scarthgap["push"]["result"] == "pushed", scarthgap["push"]


def test_the_printed_resume_line_is_the_whole_command(tmp_path):
    """What the maintainer pastes is a shell line, so nothing may trail it.

    A note behind the command - ``... (renderer scope approval ...)`` - is a
    syntax error before ``backport.py`` is ever reached, and a note woven into
    the argument list becomes arguments.  The explanation therefore sits on the
    line above, and the line below is executed here exactly as printed, with the
    prerequisite merged in between."""
    import json
    import os
    sb = Sandbox(tmp_path / "sb")
    source, prereq, _ = _prerequisite_scenario(sb)
    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--renderer-prerequisite", f"scarthgap={prereq}",
                 "--approve-renderer-scope")
    assert res.returncode == 1, (res.report, res.stderr)
    prerequisite = res.report["prerequisite"]
    prose, line = prerequisite["resume"].splitlines()
    assert "Renderer scope approval is not carried over" in prose, prose
    assert line.startswith("backport.py run "), line

    sb.merge_into_development(prerequisite["branch"])
    env = {**sb.env, "PATH": os.pathsep.join(
        (str(sb.bindir), str(ENGINE.parent), sb.env["PATH"])),
        "GH_LOG": str(sb.gh_log), "GH_FAKE_GH_MODE": sb.gh_mode}
    resumed = sb._run(["sh", "-c", line], cwd=sb.clone, env=env)
    report = json.loads(resumed.stdout)
    assert resumed.returncode == 0, (resumed.stdout[-2000:],
                                     resumed.stderr[-800:])
    assert report["status"] == "complete", report.get("reason")
    scarthgap = _by_release(report)["scarthgap"]
    assert scarthgap["push"]["result"] == "pushed", scarthgap["push"]


def test_the_resume_command_of_an_end_of_life_release_resumes_it(tmp_path):
    """A paused end-of-life release resumes only if the command re-asks for it.

    An EOL series enters the run through ``--include-eol`` alone, so a resume
    command carrying only ``--target`` selects nothing for it and exits
    successfully - the paused backport is abandoned behind a green exit code."""
    import shlex
    sb = Sandbox(tmp_path / "sb",
                 releases=("scarthgap", "wrynose", "whinlatter"))
    source, prereq, _ = _prerequisite_scenario(sb)

    res = sb.run("run", "--source", source, "--target", "scarthgap",
                 "--include-eol", "whinlatter",
                 "--renderer-prerequisite", f"whinlatter={prereq}")
    assert res.returncode == 1, (res.report, res.stderr)
    prerequisite = res.report["prerequisite"]
    assert prerequisite["blocking"] == ["whinlatter"], prerequisite
    assert "--include-eol whinlatter" in prerequisite["resume"], (
        prerequisite["resume"])

    sb.merge_into_development(prerequisite["branch"])
    argv = shlex.split(prerequisite["resume"].split("backport.py run", 1)[1])
    resumed = sb.run("run", *argv)
    assert resumed.returncode == 0, (resumed.report, resumed.stderr)
    whinlatter = _by_release(resumed.report)["whinlatter"]
    assert whinlatter["push"]["result"] == "pushed", whinlatter


def test_resuming_does_not_reselect_a_published_end_of_life_release(tmp_path):
    """Resuming an LTS release must not retry a published end-of-life release.

    The inclusion flag selects an end-of-life target by itself. Carrying it
    into the resume command would retry a release that already published and
    could fail on its existing branch."""
    import shlex
    sb = Sandbox(tmp_path / "sb", releases=("scarthgap", "whinlatter"))
    source, prereq, _ = _prerequisite_scenario(sb)

    paused = sb.run("run", "--source", source, "--target", "scarthgap",
                    "--include-eol", "whinlatter",
                    "--renderer-prerequisite", f"scarthgap={prereq}")
    assert paused.returncode == 1, (paused.report, paused.stderr)
    assert paused.report["status"] == "paused"
    targets = _by_release(paused.report)
    assert targets["scarthgap"]["decision"] == "paused"
    whinlatter = targets["whinlatter"]
    assert whinlatter["push"]["result"] == "pushed"
    published = sb.remote_head(whinlatter["branch"])
    assert published == whinlatter["commit"]

    prerequisite = paused.report["prerequisite"]
    argv = shlex.split(prerequisite["resume"].splitlines()[1])[1:]
    assert "--include-eol" not in argv
    sb.merge_into_development(prerequisite["branch"])

    resumed = sb.run(*argv)
    assert resumed.returncode == 0, (resumed.report, resumed.stderr)
    assert [target["release"] for target in resumed.report["targets"]] == [
        "scarthgap"]
    assert sb.remote_head(whinlatter["branch"]) == published
    scarthgap = _by_release(resumed.report)["scarthgap"]
    assert scarthgap["push"]["result"] == "pushed"
    assert sb.remote_head(scarthgap["branch"]) == scarthgap["commit"]


def test_resuming_from_another_directory_reads_the_same_layer_facts(tmp_path):
    """A pasted command must still read the facts given by a relative path.

    A relative path would name a different file from another directory, and
    a space or apostrophe without shell quoting would break the argument.
    Either failure would prevent the resumed run from assessing the actual
    dependency gap."""
    import json
    import os
    import shlex

    sb = Sandbox(tmp_path / "sb")
    source, prereq, _ = _prerequisite_scenario(sb)
    facts = sb.clone / "notes" / "maintainer's layer facts.json"
    facts.parent.mkdir()
    facts.write_text(json.dumps({"releases": {"scarthgap": {
        "missing": [{"name": MISSING_NAME, "provided-by": "oe-core >= 6.0"}],
    }}}), encoding="utf-8")

    paused = sb.run("run", "--source", source, "--target", "scarthgap",
                    "--renderer-prerequisite", f"scarthgap={prereq}",
                    "--layer-facts", facts.relative_to(sb.clone))
    assert paused.returncode == 1, (paused.report, paused.stderr)
    assert paused.report["status"] == "paused"
    prerequisite = paused.report["prerequisite"]
    _, command = prerequisite["resume"].splitlines()
    assert f"--layer-facts {shlex.quote(str(facts))}" in command
    sb.merge_into_development(prerequisite["branch"])

    env = {**sb.env, "PATH": os.pathsep.join(
        (str(sb.bindir), str(ENGINE.parent), sb.env["PATH"])),
        "GH_LOG": str(sb.gh_log), "GH_FAKE_GH_MODE": sb.gh_mode}
    resumed = sb._run(["sh", "-c", command], cwd=sb.root, env=env)
    report = json.loads(resumed.stdout)
    assert resumed.returncode == 1, (report, resumed.stderr)
    assert report["prerequisite"]["merged"] is True
    assert report["dependencies"]["coverage"]["scarthgap"] == (
        "declared upstream gaps this change relies on")
    scarthgap = _by_release(report)["scarthgap"]
    assert scarthgap["decision"] == "awaiting-decision"
    assert scarthgap["assessment"]["missing"][0]["name"] == MISSING_NAME
