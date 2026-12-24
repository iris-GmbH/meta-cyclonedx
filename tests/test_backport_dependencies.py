# SPDX-License-Identifier: MIT
"""Release-specific dependency gaps, decisions and skipped features (#190).

The same seam as the other backport tests: the engine CLI as a subprocess
against the disposable repositories from ``backport_sandbox``.  Whether a
release's upstream layers provide what a change needs is *declared* in a
layer-facts file (``--layer-facts``), exactly as SKILL.md tells the agent to
fill it in after checking that release's layer revisions; the engine never
invents availability, and nothing here touches the network.
"""
from backport_sandbox import (ADAPTER, RENDERER, RENDERER_CONTENT, Sandbox)

OPTIONAL_INC = "classes/extra-components.inc"
#: A feature that reads a value only newer upstream layers define.
OPTIONAL_CONTENT = (
    b'OPTIONAL_COMPONENTS ??= "${CX_DEFAULT_OPTIONAL_COMPONENTS}"\n')
MISSING_NAME = "CX_DEFAULT_OPTIONAL_COMPONENTS"
RENDERER_WITH_OPTIONAL = RENDERER_CONTENT + (
    b'\ndef render_optional(doc):\n    return []\n')
FALLBACK = f'{MISSING_NAME} ??= ""\n'


def _facts(release, revisions, missing):
    """The declaration an agent writes after checking one release's layer
    revisions; the engine treats it as the only source of upstream truth."""
    return {release: {"layer-revisions": {"openembedded-core": revisions},
                      "missing": missing}}


def _gap(name=MISSING_NAME, **kwargs):
    entry = {"name": name, "provided-by": "oe-core >= 6.0"}
    entry.update(kwargs)
    return [entry]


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


def _pr_bases(sb):
    return [call[call.index("--base") + 1] for call in sb.gh_calls()
            if call[:2] == ["pr", "create"]]


# --- an obstacle is assessed, reported and waited on --------------------------------


def test_a_declared_gap_stops_that_release_for_a_decision_and_reports_it(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    scarthgap_tip = sb.remote_head("scarthgap")
    sb.write_layer_facts({
        # scarthgap's upstream is older and lacks what the change reads;
        # wrynose was checked too and has an unrelated gap this change never
        # uses, so it must not be reported as an obstacle.
        "scarthgap": {"layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
                      "missing": _gap()},
        "wrynose": {"missing": _gap("CX_SOMETHING_ELSE")},
    })

    res = sb.run("run", "--source", sha)
    assert res.returncode == 1, res.stderr
    report = res.report
    assert report["status"] == "incomplete", report["reason"]
    targets = _by_release(report)
    scarthgap = targets["scarthgap"]
    assert scarthgap["decision"] == "awaiting-decision", scarthgap
    assert scarthgap["branch"] is None and scarthgap["commit"] is None
    assert scarthgap["push"]["result"] == "not-attempted"
    assert scarthgap["pull_request"]["result"] == "not-attempted"
    assert scarthgap["reason"], "the target must explain what it waits for"

    assessment = scarthgap["assessment"]
    assert assessment, "a blocked release comes back assessed, not silent"
    assert MISSING_NAME in assessment["obstacle"] and "scarthgap" in \
        assessment["obstacle"]
    assert MISSING_NAME in assessment["requires"]
    assert assessment["missing"][0]["provided-by"] == "oe-core >= 6.0"
    assert assessment["missing"][0]["layer-revisions"]["openembedded-core"] \
        == "kirkstone-4.0.22"
    assert assessment["missing"][0]["referenced-in"] == [f"{OPTIONAL_INC}:1"], (
        "the evidence must name where the change uses the missing thing")
    assert assessment["effort"] in ("low", "medium", "high")
    assert assessment["recommendation"] in ("backport", "skip")
    for part in ("changes", "tests", "risks", "burden"):
        assert assessment[part], f"{part} must be filled in"

    assert not [name for name in _backport_branches(sb)
                if name.endswith("-scarthgap")], (
        "an undecided release gets no branch")
    assert sb.remote_head("scarthgap") == scarthgap_tip, (
        "the undecided release branch stays exactly as it was")
    assert "scarthgap" not in _pr_bases(sb)

    for release in ("wrynose", "blacksail"):
        target = targets[release]
        assert target["decision"] == "backport", target["reason"]
        assert target["assessment"] is None
        assert target["push"]["result"] == "pushed"
        assert f"backport/{sha[:7]}-{release}" in sb.remote_branches()


def test_an_undeclared_release_gets_no_invented_obstacle(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)

    res = sb.run("run", "--source", sha)
    assert res.returncode == 0, res.stderr
    assert res.report["status"] == "complete"
    assert res.report["dependencies"]["facts"]["status"] == "not-provided"
    assert MISSING_NAME in res.report["dependencies"]["requirements"], (
        "the engine still sees what the change needs from upstream")
    for target in res.report["targets"]:
        assert target["decision"] == "backport"
        assert target["assessment"] is None, (
            "facts nobody declared mean no obstacle, never a guess")


def test_assessment_coverage_says_which_releases_were_actually_checked(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    res = sb.run("prepare", "--source", sha, "--target", "scarthgap",
                 "--target", "blacksail")
    assert res.returncode == 1, res.stderr
    coverage = res.report["dependencies"]["coverage"]
    assert "gap" in coverage["scarthgap"]
    assert "no facts declared" in coverage["blacksail"], (
        "a release the facts say nothing about is reported as unverified, "
        "never silently assumed fine")


# --- the decision is backport: prepare and verify the adaptation --------------------


def test_deciding_backport_prepares_and_verifies_the_release_adaptation(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22",
                                _gap(fallback=FALLBACK.strip())))
    scarthgap_adapter = sb.show(sb.remote_head("scarthgap"), ADAPTER)
    patch = sb.release_patch("scarthgap", ADAPTER,
                             scarthgap_adapter + FALLBACK.encode())

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--target", "wrynose",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={patch}")
    assert res.returncode == 0, (res.report, res.stderr)
    assert res.report["status"] == "complete"
    targets = _by_release(res.report)
    scarthgap = targets["scarthgap"]
    assert scarthgap["decision"] == "backport"
    assert scarthgap["assessment"]["obstacle"], "the gap stays on the record"
    assert scarthgap["push"]["result"] == "pushed"
    assert scarthgap["pull_request"]["result"] == "created"

    commits = _commits(sb, "scarthgap", _observe(sb, scarthgap["branch"]))
    assert len(commits) == 2, commits
    adaptation, feature = commits
    assert "Adapt" in adaptation["subject"] and "scarthgap" in adaptation["subject"]
    assert "not part of the requested change" in adaptation["body"], (
        "the adaptation must be recognisable as work of its own")
    assert "(cherry picked from commit" in feature["body"], (
        "the requested change keeps its own provenance")
    assert "+semver:" in adaptation["body"] and "+semver:" in feature["body"]

    ref = _observe(sb, scarthgap["branch"])
    assert sb.show(ref, ADAPTER) == scarthgap_adapter + FALLBACK.encode(), (
        "the adaptation may only add to the release adapter")
    assert sb.show(ref, ADAPTER).startswith(b"# scarthgap release configuration\n")
    assert b'EXPORT_MODE = "base"' in sb.show(ref, ADAPTER), (
        "release-local defaults survive the adaptation (ADR-0013)")
    assert sb.show(ref, RENDERER) == sb.show(sb.rev_parse("main"), RENDERER), \
        "ADR-0014 byte identity"
    checks = {check["name"]: check for check in scarthgap["checks"]}
    assert checks["repository-checks"]["result"] == "passed"
    assert checks["yocto-acceptance-build"]["result"] == "not-run"
    assert checks["release-local-defaults"]["result"] == "passed", checks
    assert scarthgap["renderer"] == {**scarthgap["renderer"], "identical": True}

    # the other release is unaffected by the decision on this one
    assert targets["wrynose"]["push"]["result"] == "pushed"
    assert targets["wrynose"]["assessment"] is None
    assert targets["wrynose"]["branch"] == f"backport/{sha[:7]}-wrynose"


def test_deciding_backport_without_the_adaptation_is_reported_not_guessed(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport")
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "incomplete"
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "backport"
    assert scarthgap["branch"] is None and scarthgap["commit"] is None
    assert MISSING_NAME in scarthgap["reason"]
    assert "adaptation" in scarthgap["reason"]
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "nothing may be created while the intent is unresolved")


def test_an_adaptation_that_rewrites_release_defaults_is_not_published(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))
    tip = sb.remote_head("scarthgap")
    rewritten = sb.show(tip, ADAPTER).replace(b'EXPORT_MODE = "base"',
                                             b'EXPORT_MODE = "adapted"') \
        + FALLBACK.encode()
    patch = sb.release_patch("scarthgap", ADAPTER, rewritten)

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={patch}")
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "incomplete"
    scarthgap = _by_release(res.report)["scarthgap"]
    checks = {check["name"]: check for check in scarthgap["checks"]}
    assert checks["release-local-defaults"]["result"] == "failed"
    assert 'EXPORT_MODE = "base"' in checks["release-local-defaults"]["detail"]
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "the branch stays local: nothing is published over release work")
    assert sb.remote_head("scarthgap") == tip
    assert scarthgap["branch"], "the local branch is kept for the maintainer"


# --- the decision is skip: unexposed feature, synchronized renderer -----------------


def test_deciding_skip_leaves_the_feature_unexposed_and_syncs_the_renderer(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_change(
        "cyclonedx-export: Export optional components",
        {RENDERER: RENDERER_WITH_OPTIONAL, OPTIONAL_INC: OPTIONAL_CONTENT})
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--target", "wrynose", "--decision", "scarthgap=skip")
    assert res.returncode == 0, (res.report, res.stderr)
    targets = _by_release(res.report)
    scarthgap = targets["scarthgap"]
    assert scarthgap["decision"] == "skip"
    assert scarthgap["assessment"]["renderer_sync"].startswith("synced")
    assert scarthgap["renderer"] == {**scarthgap["renderer"], "identical": True}
    assert scarthgap["push"]["result"] == "pushed"
    assert scarthgap["pull_request"]["result"] == "created"

    ref = _observe(sb, scarthgap["branch"])
    commits = _commits(sb, "scarthgap", ref)
    assert len(commits) == 1, commits
    assert "Sync the shared renderer" in commits[0]["subject"]
    assert "(cherry picked from commit" not in commits[0]["body"], (
        "a skipped feature must not look backported")
    assert "+semver:" in commits[0]["body"]
    # the renderer is byte-identical with development, feature code and all
    assert sb.show(ref, RENDERER) == RENDERER_WITH_OPTIONAL == sb.show(
        sb.rev_parse("main"), RENDERER)
    # no adapter wiring: the feature stays unexposed on this release
    assert sb.show(ref, ADAPTER) == sb.show(sb.remote_head("scarthgap"), ADAPTER)
    tree = sb._git("ls-tree", "--name-only", "-r", ref, cwd=sb.clone).stdout
    assert OPTIONAL_INC not in tree, (
        "the skipped feature must not be wired in on this release")
    checks = {check["name"]: check for check in scarthgap["checks"]}
    assert checks["repository-checks"]["result"] == "passed"
    assert checks["yocto-acceptance-build"]["result"] == "not-run"

    # the release that can support it gets the whole feature as usual
    wrynose = targets["wrynose"]
    assert wrynose["push"]["result"] == "pushed"
    wrynose_tree = sb._git("ls-tree", "--name-only", "-r",
                           _observe(sb, wrynose["branch"]), cwd=sb.clone).stdout
    assert OPTIONAL_INC in wrynose_tree


def test_skip_stays_incomplete_when_the_sync_needs_unapproved_work(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    feature = sb.add_dev_change(
        "cyclonedx-export: Export optional components",
        {RENDERER: RENDERER_WITH_OPTIONAL, OPTIONAL_INC: OPTIONAL_CONTENT})
    # unrelated renderer work that landed later on development: importing it
    # would widen the release scope beyond the requested change (ADR-0014)
    sb.add_dev_commit(subject="meta_cyclonedx: Tune component sorting",
                      path=RENDERER,
                      content=RENDERER_WITH_OPTIONAL + b"\n# reordered\n",
                      trailers=("+semver: patch",))
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    res = sb.run("run", "--source", feature, "--target", "scarthgap",
                 "--decision", "scarthgap=skip")
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "incomplete"
    scarthgap = _by_release(res.report)["scarthgap"]
    scarthgap_tip = sb.remote_head("scarthgap")
    assert scarthgap["decision"] == "skip"
    assert scarthgap["branch"] is None and scarthgap["commit"] is None
    assert scarthgap["worktree"] is None
    assert scarthgap["renderer"]["identical"] is False, (
        "the report must say parity is not reached, not stay silent")
    assert _renderer_commits(scarthgap), (
        "the unapproved renderer commits the sync would import are named")
    assert scarthgap["push"]["result"] == "not-attempted"
    assert scarthgap["pull_request"]["result"] == "not-attempted"
    assert "--approve-renderer-scope" in scarthgap["reason"], (
        "the report must name the approval that would unblock it")
    assert not _backport_branches(sb), (
        "no release-only renderer edit may be produced and published")
    assert sb.remote_head("scarthgap") == scarthgap_tip, (
        "the refused release branch is left exactly as it was")


def test_a_skipped_release_with_nothing_to_sync_creates_nothing(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--target", "wrynose", "--decision", "scarthgap=skip")
    assert res.returncode == 0, res.stderr
    assert res.report["status"] == "complete"
    targets = _by_release(res.report)
    scarthgap = targets["scarthgap"]
    assert scarthgap["decision"] == "skip"
    assert scarthgap["branch"] is None and scarthgap["commit"] is None
    assert "already byte-identical" in scarthgap["assessment"]["renderer_sync"]
    assert not [name for name in _backport_branches(sb)
                if name.endswith("-scarthgap")]
    assert targets["wrynose"]["push"]["result"] == "pushed"


# --- reuse continues the branch, never the verdict ---------------------------------


def test_a_prepared_skip_branch_is_reused_and_published(tmp_path):
    """A legitimate ``skip`` branch - the renderer sync alone, with no
    ``cherry picked from`` line anywhere - is this run's prepared work and
    must be continued and published, not refused as a collision."""
    sb = Sandbox(tmp_path / "sb")
    feature = sb.add_dev_change(
        "cyclonedx-export: Export optional components",
        {RENDERER: RENDERER_WITH_OPTIONAL, OPTIONAL_INC: OPTIONAL_CONTENT})
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    prepared = sb.run("prepare", "--source", feature, "--target", "scarthgap",
                      "--decision", "scarthgap=skip")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    prepared_commit = prepared.report["targets"][0]["commit"]
    assert prepared.report["targets"][0]["push"]["result"] == "not-attempted"

    res = sb.run("run", "--source", feature, "--target", "scarthgap",
                 "--decision", "scarthgap=skip")
    assert res.returncode == 0, (res.report, res.stderr)
    target = res.report["targets"][0]
    assert target["commit"] == prepared_commit, (
        "the prepared sync commit is continued, not duplicated")
    assert target["push"]["result"] == "pushed"
    ref = _observe(sb, target["branch"])
    added = _commits(sb, "scarthgap", ref)
    assert len(added) == 1, f"the sync must not stack on a rerun: {added}"
    assert "Sync the shared renderer" in added[0]["subject"]
    assert "(cherry picked from commit" not in added[0]["body"]


def test_a_blocked_adaptation_stays_blocked_on_the_rerun(tmp_path):
    """Work no run recorded stays blocked, whatever its commits look like.

    The first run committed the adaptation and found the declared gap still
    unresolved, so it never recorded the branch as prepared work.  Re-running
    the same command therefore has nothing to continue: round 5 refuses the
    branch as not this run's work instead of reasoning about it from its
    commits, and publishes nothing either way."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))
    patch = sb.release_patch("scarthgap", ADAPTER,
                             sb.show(sb.remote_head("scarthgap"), ADAPTER)
                             + b"# a comment only, nothing that resolves\n")

    first = sb.run("run", "--source", sha, "--target", "scarthgap",
                   "--decision", "scarthgap=backport",
                   "--adaptation", f"scarthgap={patch}")
    assert first.returncode == 1, (first.report, first.stderr)
    scarthgap = _by_release(first.report)["scarthgap"]
    assert "unresolved" in scarthgap["reason"]
    assert not _backport_branches(sb)

    again = sb.run("run", "--source", sha, "--target", "scarthgap",
                   "--decision", "scarthgap=backport",
                   "--adaptation", f"scarthgap={patch}")
    assert again.returncode == 1, (again.report, again.stderr)
    assert again.report["status"] == "incomplete"
    target = _by_release(again.report)["scarthgap"]
    assert "not this run" in target["reason"], target["reason"]
    assert target["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "work whose declared gap never resolved is never published, not even "
        "by a second invocation")
    assert sb.remote_head("scarthgap") == sb.rev_parse("scarthgap")


# --- skip and inherited renderer scope (ADR-0014) -------------------------------------


def test_skip_publishes_a_parity_it_did_not_import_and_names_what_it_rests_on(
        tmp_path):
    """A parity that is already there is not scope this run imports.

    Round 5 took the history out of the parity decision: where the release's
    renderer already holds the development bytes - even because development-only
    commits put them there - nothing new comes onto the branch, so nothing
    needs approving.  What stays in the report is the honest note about what
    that parity rests on, ``renderer.dev_only_commits``."""
    sb = Sandbox(tmp_path / "sb")
    feature = sb.add_dev_change(
        "cyclonedx-export: Export optional components",
        {RENDERER: RENDERER_WITH_OPTIONAL, OPTIONAL_INC: OPTIONAL_CONTENT})
    later = sb.add_dev_commit(subject="meta_cyclonedx: Tune component sorting",
                              path=RENDERER,
                              content=RENDERER_WITH_OPTIONAL
                              + b"\n# reordered\n",
                              trailers=("+semver: patch",))
    # scarthgap's renderer already matches development, inherited through a
    # squash that took the unrelated renderer work along with the feature
    sb.squash_backport_onto("scarthgap", RENDERER,
                            RENDERER_WITH_OPTIONAL + b"\n# reordered\n",
                            "meta_cyclonedx: Sync the shared renderer with "
                            "development")
    adapter_only = sb.add_dev_commit(
        subject="cyclonedx-export: Export one more field",
        path="classes/one-more-field.inc",
        content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))
    tip = sb.remote_head("scarthgap")

    res = sb.run("run", "--source", adapter_only, "--target", "scarthgap",
                 "--decision", "scarthgap=skip")
    assert res.returncode == 0, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["branch"] is None and scarthgap["worktree"] is None
    assert scarthgap["renderer"]["identical"] is True, (
        "the bytes are the whole question")
    assert _renderer_commits(scarthgap), (
        "the development-only commits the parity rests on are named")
    assert not _backport_branches(sb)
    assert sb.remote_head("scarthgap") == tip

    approved = sb.run("run", "--source", adapter_only, "--target", "scarthgap",
                      "--decision", "scarthgap=skip",
                      "--approve-renderer-scope")
    assert approved.returncode == 0, (approved.report, approved.stderr)
    target = _by_release(approved.report)["scarthgap"]
    assert target["decision"] == "skip"
    assert target["branch"] is None, (
        "parity is already there; approval records the scope, it does not "
        "invent a commit")
    assert sb.remote_head("scarthgap") == tip


# --- BitBake's own operator precedence in the defaults check -------------------------


def _weak_defaults_scenario(tmp_path):
    """scarthgap sets its release-local knob twice weakly (``??=``) and once
    immediately (``?=``); a development change needs the upstream gap."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22",
                                _gap(fallback=FALLBACK.strip())))
    tip_adapter = sb.show(sb.remote_head("scarthgap"), ADAPTER)
    sb.squash_backport_onto(
        "scarthgap", ADAPTER,
        tip_adapter + b'\nCX_LTS ??= "the draft default"\n'
                       b'CX_LTS ??= "the shipped default"\n'
                       b'CX_MAY ?= "the release default"\n'
                       b'CX_MAY ?= "ignored by BitBake"\n',
        "cyclonedx-export: Set the release defaults")
    return sb, sha, sb.show(sb.remote_head("scarthgap"), ADAPTER)


def test_a_trailing_weak_default_in_the_adaptation_overrules_the_release(
        tmp_path):
    """``??=`` defaults apply at the *end* of the parse and the last wins, so
    an adaptation that tacks another weak default onto the release file does
    rewrite what the release ships - exactly as a plain reassignment would
    (bitbake-user-manual, "Setting a weak default value")."""
    sb, sha, weak_tip = _weak_defaults_scenario(tmp_path)
    patch = sb.release_patch(
        "scarthgap", ADAPTER,
        weak_tip + FALLBACK.encode()
        + b'\nCX_LTS ??= "the adaptation preference"\n',
        name="weak-overrule.patch")

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={patch}")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    checks = {c["name"]: c for c in scarthgap["checks"]}
    assert checks["release-local-defaults"]["result"] == "failed", (
        "the shipped weak default is what the release holds; a later weak "
        "line in the adaptation outvotes it and ADR-0013 forbids that")
    assert "CX_LTS" in checks["release-local-defaults"]["detail"]
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not [name for name in _backport_branches(sb)
                if name.endswith("-scarthgap")]


def test_a_trailing_immediate_default_in_the_adaptation_changes_nothing(
        tmp_path):
    """``?=`` is immediate and first-wins, so an adaptation adding one after
    the release's own ``?=`` line changes nothing the release ships - the
    defaults check passes and the branch publishes."""
    sb, sha, weak_tip = _weak_defaults_scenario(tmp_path)
    patch = sb.release_patch(
        "scarthgap", ADAPTER,
        weak_tip + FALLBACK.encode()
        + b'\nCX_MAY ?= "the adaptation preference"\n',
        name="may-add.patch")

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={patch}")
    assert res.returncode == 0, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    checks = {c["name"]: c for c in scarthgap["checks"]}
    assert checks["release-local-defaults"]["result"] == "passed"
    assert scarthgap["push"]["result"] == "pushed"


# --- checks stay honest ------------------------------------------------------------


def test_a_failing_check_on_the_adapted_release_is_reported_not_published(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22",
                                _gap(fallback=FALLBACK.strip())))
    patch = sb.release_patch("scarthgap", ADAPTER,
                             sb.show(sb.remote_head("scarthgap"), ADAPTER)
                             + FALLBACK.encode())

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={patch}",
                 check_command="echo kas-recipe-missing 1>&2; exit 9")
    assert res.returncode == 1, res.stderr
    assert res.report["status"] == "incomplete"
    scarthgap = _by_release(res.report)["scarthgap"]
    checks = {check["name"]: check for check in scarthgap["checks"]}
    assert checks["repository-checks"]["result"] == "failed"
    assert "kas-recipe-missing" in checks["repository-checks"]["detail"]
    assert checks["yocto-acceptance-build"]["result"] == "not-run"
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb)


# --- the gates that hold even for a decided release --------------------------------


def test_a_skip_decision_still_waits_for_an_unmerged_prerequisite(tmp_path):
    """``skip`` decides the *feature*, not the shared renderer.

    A skipped feature still needs the branch's renderer byte-identical with
    development, so a release whose prerequisite has not landed may not publish
    a renderer sync past it - it waits like every other affected target."""
    sb = Sandbox(tmp_path / "sb")
    feature = sb.add_dev_change(
        "cyclonedx-export: Export optional components",
        {RENDERER: RENDERER_WITH_OPTIONAL, OPTIONAL_INC: OPTIONAL_CONTENT})
    prereq = sb.dev_patch(RENDERER, RENDERER_WITH_OPTIONAL + (
        b"\ndef render_optional_legacy(doc):\n    return []\n"),
        name="shared-renderer.patch")
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22",
                               _gap(fallback=FALLBACK.strip())))

    res = sb.run("run", "--source", feature, "--target", "scarthgap",
                 "--decision", "scarthgap=skip",
                 "--renderer-prerequisite", f"scarthgap={prereq}")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "paused", res.report["reason"]
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "paused", (
        "a skipped release must not be prepared past an unmerged prerequisite")
    assert scarthgap["branch"] is None and scarthgap["commit"] is None
    assert scarthgap["worktree"] is None
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "pausing creates no branch, not even a renderer-only one")
    assert sb.remote_head("scarthgap") == sb.rev_parse("scarthgap")


def test_an_adaptation_for_a_release_that_never_asked_for_it_is_not_committed(
        tmp_path):
    """An ``--adaptation`` patch is the work a decision approved, nothing more.

    Passed for a release with no dependency gap and no ``--decision``, it is
    unrelated scope: committing it would put changes on a release branch that
    nobody assessed or asked for (ADR-0013), so it is reported and left out."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    patch = sb.release_patch("scarthgap", "classes/extra-unrelated.inc",
                             b'UNRELATED = "not part of this change"\n')

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--adaptation", f"scarthgap={patch}")
    assert res.returncode == 1, (res.report, res.stderr)
    assert res.report["status"] == "incomplete"
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["adaptation"] is None or not scarthgap["adaptation"].get(
        "commit"), "the unrequested patch may not become a commit"
    assert "unrequested" in scarthgap["reason"] or "scope" in \
        scarthgap["reason"], scarthgap["reason"]
    assert not _backport_branches(sb), (
        "an unrequested adaptation creates nothing at all")
    assert sb.remote_head("scarthgap") == sb.rev_parse("scarthgap")

    # with the decision that makes it requested work, the same patch is used
    decided = sb.run("run", "--source", sha, "--target", "scarthgap",
                     "--decision", "scarthgap=backport",
                     "--adaptation", f"scarthgap={patch}")
    assert decided.returncode == 0, (decided.report, decided.stderr)
    assert _backport_branches(sb), "the decision is what makes it in scope"


def test_an_adaptation_that_reassigns_a_release_default_later_is_not_published(
        tmp_path):
    """An adaptation may add to a release, it may not outvote its defaults.

    Keeping the release-local line and assigning the same variable again further
    down undoes it just as surely as deleting it, and ADR-0013 says the release
    keeps what it ships by default."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22",
                               _gap(fallback=FALLBACK.strip())))
    tip_adapter = sb.show(sb.remote_head("scarthgap"), ADAPTER)
    patch = sb.release_patch(
        "scarthgap", ADAPTER,
        tip_adapter + FALLBACK.encode()
        + b'\nEXPORT_MODE = "overruled-by-the-adaptation"\n',
        name="adapt-overrule.patch")

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={patch}")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    checks = {check["name"]: check for check in scarthgap["checks"]}
    assert checks["release-local-defaults"]["result"] == "failed", (
        "a later reassignment of a release-local setting is a rewrite of it")
    assert "EXPORT_MODE" in checks["release-local-defaults"]["detail"]
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not [name for name in _backport_branches(sb)
                if name.endswith("-scarthgap")], (
        "a branch that rewrote release defaults is never published")


def test_a_gap_declared_on_the_second_inherited_class_is_still_a_gap(tmp_path):
    """Every name a line names is a dependency, not just the first.

    ``inherit a b`` uses two classes; a facts file that declares the *second*
    one missing describes a real obstacle, so reading only the first token would
    silently backport something the release cannot build."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export via two classes",
        path="classes/two-classes.bbclass",
        content=b"inherit cyclonedx-base cyclonedx-optional\n")
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22",
                                [{"name": "cyclonedx-optional",
                                  "provided-by": "oe-core >= 6.0"}]))

    res = sb.run("run", "--source", sha, "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "awaiting-decision", (
        "the gap on the second inherited class must be seen")
    assert "cyclonedx-optional" in scarthgap["assessment"]["obstacle"]
    assert "cyclonedx-optional" in res.report["dependencies"]["requirements"]
    assert "cyclonedx-base" in res.report["dependencies"]["requirements"]

    # and a require line's second file is read the same way
    other = sb.add_dev_commit(
        subject="cyclonedx-export: Require two includes",
        path="classes/requires.bbclass",
        content=b"require classes/base.inc classes/extra-bb.inc\n")
    sb.write_layer_facts(_facts("wrynose", "kirkstone-4.0.22",
                                [{"name": "classes/extra-bb.inc",
                                  "provided-by": "oe-core >= 6.0"}]))
    res = sb.run("run", "--source", other, "--target", "wrynose")
    assert res.returncode == 1, (res.report, res.stderr)
    assert "classes/extra-bb.inc" in res.report["dependencies"]["requirements"]
    assert _by_release(res.report)["wrynose"]["decision"] == \
        "awaiting-decision"


# --- the assess -> ask -> re-invoke loop -------------------------------------------


def test_the_assessment_and_the_decision_are_two_runs_that_keep_the_work(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22",
                                _gap(fallback=FALLBACK.strip())))

    assessed = sb.run("prepare", "--source", sha, "--target", "scarthgap")
    assert assessed.returncode == 1, assessed.stderr
    target = assessed.report["targets"][0]
    assert target["decision"] == "awaiting-decision"
    assert "--decision scarthgap" in target["reason"], (
        "the report must say how to continue")
    assert target["assessment"]["recommendation"] == "backport"
    assert not _backport_branches(sb)

    patch = sb.release_patch("scarthgap", ADAPTER,
                             sb.show(sb.remote_head("scarthgap"), ADAPTER)
                             + FALLBACK.encode())
    decided = sb.run("run", "--source", sha, "--target", "scarthgap",
                     "--decision", "scarthgap=backport",
                     "--adaptation", f"scarthgap={patch}")
    assert decided.returncode == 0, (decided.report, decided.stderr)
    assert decided.report["status"] == "complete"
    decided_target = decided.report["targets"][0]
    assert decided_target["adaptation"]["commit"]
    assert decided_target["push"]["result"] == "pushed"
    assert decided_target["assessment"]["obstacle"] == \
        target["assessment"]["obstacle"], (
        "the decision must rest on the same evidence as the assessment")


# --- an unusable facts file is refused, not ignored --------------------------------


def test_the_facts_seam_also_arrives_through_the_environment(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    facts = sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    silent = sb.run("prepare", "--source", sha, "--target", "scarthgap",
                    layer_facts=None)
    assert silent.returncode == 0, silent.stderr
    assert silent.report["targets"][0]["decision"] == "backport", (
        "facts that never reach the engine cannot create an obstacle")

    res = sb.run("prepare", "--source", sha, "--target", "scarthgap",
                 layer_facts=None,
                 extra_env={"META_CX_LAYER_FACTS": facts})
    assert res.returncode == 1, res.stderr
    assert res.report["targets"][0]["decision"] == "awaiting-decision"
    assert res.report["dependencies"]["facts"]["source"] == str(facts.resolve())


def test_an_unusable_facts_file_stops_the_run(tmp_path):
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit()
    facts = sb.root / "broken-facts.json"
    facts.write_text('{"releases": "scarthgap"}\n')

    res = sb.run("run", "--source", sha, layer_facts=facts)
    assert res.returncode == 2, res.stderr
    assert res.report["status"] == "stopped"
    assert "layer facts" in res.report["reason"]
    assert not _backport_branches(sb)


# --- round 3: content identity on reuse, honest skip and gap resolution ----------


def test_a_skip_branch_carrying_an_adaptation_commit_is_not_reused(tmp_path):
    """Skip means unexposed: an adaptation commit is never skip's work.

    A ``skip`` branch may contain neither a picked change nor an adaptation
    commit.  A commit that only borrows the adaptation commit's subject
    forces the reuse check onto content - and the content says this is not
    the branch the skip decision prepared."""
    sb = Sandbox(tmp_path / "sb")
    feature = sb.add_dev_change(
        "cyclonedx-export: Export optional components",
        {RENDERER: RENDERER_WITH_OPTIONAL, OPTIONAL_INC: OPTIONAL_CONTENT})
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))
    prepared = sb.run("prepare", "--source", feature, "--target", "scarthgap",
                      "--decision", "scarthgap=skip")
    assert prepared.returncode == 0, (prepared.report, prepared.stderr)
    branch = prepared.report["targets"][0]["branch"]
    sb._git("worktree", "remove", "--force",
            str(sb.clone / ".backport" / f"{feature[:7]}-scarthgap"),
            cwd=sb.clone)
    extra = sb.root / "extra"
    sb._git("worktree", "add", "-q", str(extra), branch, cwd=sb.clone)
    sb._commit(extra, ADAPTER,
               sb.show(sb.rev_parse("HEAD"), ADAPTER) + b'KNOB = "1"\n',
               "cyclonedx-export: Adapt the backported change for scarthgap")
    sb._git("worktree", "remove", "--force", str(extra), cwd=sb.clone)

    res = sb.run("publish", "--source", feature, "--target", "scarthgap",
                 "--decision", "scarthgap=skip")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "a skip branch whose content reaches beyond the renderer sync is "
        "not this run's prepared work and is never published")


def test_a_blocked_adaptation_stays_blocked_when_the_rerun_drops_the_flags(
        tmp_path):
    """Reuse must validate even without the flags that made the work.

    The first run committed the adaptation and stayed blocked on the
    unresolved gap.  The rerun forgot ``--adaptation`` and the facts file:
    the branch still carries a commit this invocation cannot account for,
    and that amnesia must not read as permission to publish."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))
    patch = sb.release_patch("scarthgap", ADAPTER,
                             sb.show(sb.remote_head("scarthgap"), ADAPTER)
                             + b"# a comment only, nothing that resolves\n")
    first = sb.run("run", "--source", sha, "--target", "scarthgap",
                   "--decision", "scarthgap=backport",
                   "--adaptation", f"scarthgap={patch}")
    assert first.returncode == 1, (first.report, first.stderr)
    assert "unresolved" in _by_release(first.report)["scarthgap"]["reason"]

    again = sb.run("run", "--source", sha, "--target", "scarthgap",
                   layer_facts=None)
    assert again.returncode == 1, (again.report, again.stderr)
    target = _by_release(again.report)["scarthgap"]
    assert target["push"]["result"] == "not-attempted"
    assert not _backport_branches(sb), (
        "work this invocation cannot identify as its own is never published")
    assert sb.remote_head("scarthgap") == sb.rev_parse("scarthgap")


def test_a_skip_sync_may_not_import_renderer_work_the_change_never_touched(
        tmp_path):
    """Parity bytes the requested change never carried still need approval.

    When the source never touches the renderer, the source's own tree
    already shows the development bytes and the skip-sync looks free - but
    the release is behind, and the only way to those bytes runs through
    unrelated development-only renderer commits.  That is imported scope
    (ADR-0014) and needs the same approval as importing it directly."""
    sb = Sandbox(tmp_path / "sb")
    later = sb.add_dev_commit(subject="meta_cyclonedx: Tune component sorting",
                              path=RENDERER,
                              content=RENDERER_CONTENT + b"\n# reordered\n",
                              trailers=("+semver: patch",))
    adapter_only = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))
    tip = sb.remote_head("scarthgap")

    res = sb.run("run", "--source", adapter_only, "--target", "scarthgap",
                 "--decision", "scarthgap=skip")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["branch"] is None and scarthgap["worktree"] is None
    assert scarthgap["renderer"]["identical"] is False
    assert _renderer_commits(scarthgap), (
        "the development-only renderer commits the sync would import are "
        "named")
    assert "--approve-renderer-scope" in scarthgap["reason"]
    assert not _backport_branches(sb)
    assert sb.remote_head("scarthgap") == tip, (
        "publishing development-only renderer work onto the release needs "
        "approval first, on the skip path exactly as on the backport path")

    approved = sb.run("run", "--source", adapter_only, "--target", "scarthgap",
                      "--decision", "scarthgap=skip",
                      "--approve-renderer-scope")
    assert approved.returncode == 0, (approved.report, approved.stderr)
    target = _by_release(approved.report)["scarthgap"]
    assert target["push"]["result"] == "pushed"
    ref = _observe(sb, target["branch"])
    assert sb.show(ref, RENDERER) == RENDERER_CONTENT + b"\n# reordered\n"
    tree = sb._git("ls-tree", "--name-only", "-r", ref, cwd=sb.clone).stdout
    assert OPTIONAL_INC not in tree, "the feature stays unexposed on a skip"


def test_a_merge_source_scans_the_names_its_branch_commits_introduced(tmp_path):
    """A merge's combined diff is not what the change added.

    Lines that only a pull-request parent introduced are invisible to
    ``git show`` on the merge; reading the first-parent diff is what keeps
    a declared upstream gap from going unnoticed - and the affected release
    from being prepared and published without ever being assessed."""
    sb = Sandbox(tmp_path / "sb")
    merge, landed = sb.add_merged_pr(
        179, resolution=(OPTIONAL_INC, OPTIONAL_CONTENT),
        merge_resolution=("classes/merged-resolution.inc",
                          b'RESOLVED = "merge only"\n'))
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))

    res = sb.run("run", "--source", "#179", "--target", "scarthgap")
    assert res.returncode == 1, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["decision"] == "awaiting-decision", scarthgap["reason"]
    assert MISSING_NAME in scarthgap["reason"], (
        "what a parent introduced is part of what the change references")
    assert not _backport_branches(sb)


def test_an_adaptation_that_replaces_the_missing_value_resolves_the_gap(
        tmp_path):
    """#190: an adaptation may remove the need, not define the name.

    Replacing an unavailable upstream value with a supported equivalent is
    the normal adaptation; requiring the branch to *define* the name the
    upstream lacks fails the adaptation that works.  Content that still
    references the unavailable value stays blocked."""
    sb = Sandbox(tmp_path / "sb")
    sha = sb.add_dev_commit(
        subject="cyclonedx-export: Export optional components",
        path=OPTIONAL_INC, content=OPTIONAL_CONTENT)
    sb.write_layer_facts(_facts("scarthgap", "kirkstone-4.0.22", _gap()))
    replacement = sb.dev_patch(OPTIONAL_INC, b'OPTIONAL_COMPONENTS ??= ""\n')

    res = sb.run("run", "--source", sha, "--target", "scarthgap",
                 "--decision", "scarthgap=backport",
                 "--adaptation", f"scarthgap={replacement}")
    assert res.returncode == 0, (res.report, res.stderr)
    scarthgap = _by_release(res.report)["scarthgap"]
    assert scarthgap["push"]["result"] == "pushed"
    ref = _observe(sb, scarthgap["branch"])
    assert MISSING_NAME not in sb.show(ref, OPTIONAL_INC).decode(), (
        "the adapted content no longer references the unavailable name")
