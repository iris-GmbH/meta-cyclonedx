# SPDX-License-Identifier: MIT
"""Unit tests for the on-demand pinned-kas fetch (no build, no network).

The harness reads its kas release pin from the tracked one-line
``kas-version.txt`` at the repository root and shallow-clones that tag
into the git-ignored integration workspace on demand. Every test here
drives those paths through the module's injection seams, so the unit
tier never touches git, the network, or a container engine.
"""
import re
import shutil
import subprocess

import pytest

from tests.integration import kas_env


# --- the pin file -----------------------------------------------------------


#: A synthetic pin every fetch test injects through the seams. It is
#: deliberately not the live ``kas-version.txt`` value, so no test can
#: pass by coinciding with the current pin and a pin bump stays the one
#: tracked edit the spec promises.
TEST_PIN = "9.9"


def test_pin_is_read_from_the_one_line_file_at_the_repository_root(tmp_path):
    assert kas_env.KAS_PIN_FILE == kas_env.REPO_ROOT / "kas-version.txt"
    lines = kas_env.KAS_PIN_FILE.read_text().splitlines()
    assert len(lines) == 1, f"{kas_env.KAS_PIN_FILE} must be a one-line file"
    assert re.fullmatch(r"\d[\w.-]*", lines[0]), lines[0]
    synthetic = tmp_path / "kas-version.txt"
    synthetic.write_text(f"{TEST_PIN}\n")
    assert kas_env.kas_pin(synthetic) == TEST_PIN, (
        "the pin must be read from the file, never hardcoded"
    )


def test_pin_helper_tolerates_surrounding_whitespace(tmp_path):
    pin = tmp_path / "kas-version.txt"
    pin.write_text(f"  {TEST_PIN}  \n")
    assert kas_env.kas_pin(pin) == TEST_PIN


def test_pin_helper_errors_on_an_empty_pin_file(tmp_path):
    pin = tmp_path / "kas-version.txt"
    pin.write_text("\n")
    with pytest.raises(RuntimeError, match="kas-version.txt"):
        kas_env.kas_pin(pin)


# --- the fetched checkout's location ----------------------------------------


def test_kas_checkout_lives_in_the_git_ignored_workspace():
    assert kas_env.KAS_DIR == kas_env.WORKSPACE / "kas"
    assert kas_env.KAS_CONTAINER == kas_env.WORKSPACE / "kas" / "kas-container"
    assert kas_env.KAS_DIR != kas_env.REPO_ROOT / "tools" / "kas"


# --- the container-mode version tie against the pin file --------------------


def _wrapper(tmp_path, version):
    wrapper = tmp_path / "kas-container"
    wrapper.write_text(f'#!/bin/sh\nKAS_CONTAINER_SCRIPT_VERSION="{version}"\n')
    return wrapper


def test_wrapper_script_matching_the_pin_passes_the_tie(tmp_path, monkeypatch):
    monkeypatch.setattr(kas_env, "KAS_CONTAINER", _wrapper(tmp_path, TEST_PIN))
    assert kas_env.check_kas_pin(pin=lambda: TEST_PIN) == (TEST_PIN, TEST_PIN)


def test_wrapper_script_disagreeing_with_the_pin_names_both_sides(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(kas_env, "KAS_CONTAINER", _wrapper(tmp_path, "6.0"))
    with pytest.raises(RuntimeError) as excinfo:
        kas_env.check_kas_pin(pin=lambda: TEST_PIN)
    assert "6.0" in str(excinfo.value) and TEST_PIN in str(excinfo.value)


def test_wrapper_script_without_a_version_line_is_a_hard_error(
    tmp_path, monkeypatch
):
    wrapper = tmp_path / "kas-container"
    wrapper.write_text("#!/bin/sh\n")
    monkeypatch.setattr(kas_env, "KAS_CONTAINER", wrapper)
    with pytest.raises(RuntimeError, match="KAS_CONTAINER_SCRIPT_VERSION"):
        kas_env.check_kas_pin(pin=lambda: TEST_PIN)


# --- the on-demand checkout -------------------------------------------------


class _FakeGit:
    """Records injected git invocations; fakes clone's side effects."""

    def __init__(self, dest, fail=False, wrapper=True):
        self.dest = dest
        self.fail = fail
        self.wrapper = wrapper
        self.calls = []
        self.tree_at_clone = None

    def __call__(self, command, **kwargs):
        self.calls.append((list(command), kwargs))
        if command[:2] == ["git", "clone"]:
            self.tree_at_clone = (
                sorted(p.name for p in self.dest.iterdir())
                if self.dest.exists()
                else []
            )
            if self.fail:
                raise subprocess.CalledProcessError(128, command)
            shutil.rmtree(self.dest, ignore_errors=True)
            self.dest.mkdir(parents=True)
            if self.wrapper:
                (self.dest / "kas-container").write_text(
                    f'KAS_CONTAINER_SCRIPT_VERSION="{TEST_PIN}"\n'
                )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")


def _checkout_dir(tmp_path):
    dest = tmp_path / "ws" / "kas"
    return tmp_path, dest


def test_missing_checkout_shallow_clones_the_pinned_tag(tmp_path):
    _, dest = _checkout_dir(tmp_path)
    git = _FakeGit(dest)
    checkout = kas_env.ensure_kas_checkout(
        dest=dest, pin=lambda: TEST_PIN, run=git, get=lambda key: None,
        head_tags=lambda path: [TEST_PIN],
    )
    assert checkout == dest
    assert git.calls == [
        (
            ["git", "clone", "--depth", "1", "--branch", TEST_PIN,
             "--single-branch", "https://github.com/siemens/kas", str(dest)],
            {"capture_output": True, "text": True, "check": True},
        )
    ]


def test_checkout_at_the_pin_is_reused_untouched(tmp_path):
    _, dest = _checkout_dir(tmp_path)
    dest.mkdir(parents=True)
    sentinel = dest / "sentinel"
    sentinel.write_text("warm")
    seen = []

    def head_tags(path):
        seen.append(path)
        return [TEST_PIN]

    def never(*args, **kwargs):
        raise AssertionError("reusing a pinned checkout must not run git")

    checkout = kas_env.ensure_kas_checkout(
        dest=dest, pin=lambda: TEST_PIN, run=never, get=lambda key: None,
        head_tags=head_tags,
    )
    assert checkout == dest
    assert seen == [dest]
    assert sentinel.read_text() == "warm"


def test_checkout_with_two_tags_at_head_is_reused(tmp_path):
    _, dest = _checkout_dir(tmp_path)
    dest.mkdir(parents=True)
    sentinel = dest / "sentinel"
    sentinel.write_text("warm")

    def never(*args, **kwargs):
        raise AssertionError("reusing a pinned checkout must not run git")

    checkout = kas_env.ensure_kas_checkout(
        dest=dest, pin=lambda: TEST_PIN, run=never, get=lambda key: None,
        head_tags=lambda path: [TEST_PIN, f"v{TEST_PIN}"],
    )
    assert checkout == dest
    assert sentinel.read_text() == "warm"


def test_head_tags_lists_every_tag_pointing_at_head(tmp_path, monkeypatch):
    def fake_git(*args, cwd=None):
        return "4.4\nv4.4\n"

    monkeypatch.setattr(kas_env, "_git", fake_git)
    assert kas_env._head_tags(tmp_path) == ["4.4", "v4.4"]


def test_checkout_at_another_tag_is_removed_and_refetched(tmp_path):
    _, dest = _checkout_dir(tmp_path)
    dest.mkdir(parents=True)
    (dest / "sentinel").write_text("stale")
    git = _FakeGit(dest)
    kas_env.ensure_kas_checkout(
        dest=dest, pin=lambda: TEST_PIN, run=git, get=lambda key: None,
        head_tags=lambda path: (
            ["5.4"] if (dest / "sentinel").exists() else [TEST_PIN]
        ),
    )
    assert [c[0] for c in git.calls] == [
        ["git", "clone", "--depth", "1", "--branch", TEST_PIN,
         "--single-branch", "https://github.com/siemens/kas", str(dest)]
    ]
    assert "sentinel" not in git.tree_at_clone, "stale tree must be removed"


def test_unreadable_checkout_is_removed_and_refetched(tmp_path):
    _, dest = _checkout_dir(tmp_path)
    dest.mkdir(parents=True)
    (dest / "sentinel").write_text("broken")
    git = _FakeGit(dest)
    kas_env.ensure_kas_checkout(
        dest=dest, pin=lambda: TEST_PIN, run=git, get=lambda key: None,
        head_tags=lambda path: (
            [] if (dest / "sentinel").exists() else [TEST_PIN]
        ),
    )
    assert len(git.calls) == 1
    assert "sentinel" not in git.tree_at_clone


def test_repo_url_override_moves_the_clone_source(tmp_path, monkeypatch):
    _, dest = _checkout_dir(tmp_path)
    monkeypatch.setenv("KAS_REPO_URL", "https://mirror.example/kas.git")
    git = _FakeGit(dest)
    kas_env.ensure_kas_checkout(
        dest=dest, pin=lambda: TEST_PIN, run=git,
        head_tags=lambda path: [TEST_PIN],
    )
    command, _ = git.calls[0]
    assert command[7] == "https://mirror.example/kas.git"


def test_clone_failure_raises_a_fetch_error_naming_the_source(tmp_path):
    _, dest = _checkout_dir(tmp_path)
    git = _FakeGit(dest, fail=True)
    with pytest.raises(kas_env.KasFetchError) as excinfo:
        kas_env.ensure_kas_checkout(
            dest=dest, pin=lambda: TEST_PIN, run=git, get=lambda key: None
        )
    assert "https://github.com/siemens/kas" in str(excinfo.value)
    assert "KAS_REPO_URL" in str(excinfo.value)


def test_clone_without_a_wrapper_script_is_a_fetch_error(tmp_path):
    _, dest = _checkout_dir(tmp_path)
    git = _FakeGit(dest, wrapper=False)
    with pytest.raises(kas_env.KasFetchError):
        kas_env.ensure_kas_checkout(
            dest=dest, pin=lambda: TEST_PIN, run=git, get=lambda key: None
        )


def test_clone_at_a_moved_branch_with_the_tags_name_is_a_fetch_error(tmp_path):
    # `git clone --branch` prefers a branch over an identically named tag:
    # a mirror carrying a moved branch named like the release must not
    # pass for the pinned checkout, even when its wrapper still reports
    # the pinned version (the tag-membership check catches it here).
    _, dest = _checkout_dir(tmp_path)
    git = _FakeGit(dest)
    with pytest.raises(kas_env.KasFetchError) as excinfo:
        kas_env.ensure_kas_checkout(
            dest=dest, pin=lambda: TEST_PIN, run=git, get=lambda key: None,
            head_tags=lambda path: [],
        )
    message = str(excinfo.value)
    assert "https://github.com/siemens/kas" in message
    assert "KAS_REPO_URL" in message
    assert TEST_PIN in message