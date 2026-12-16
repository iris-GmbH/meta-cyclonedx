# SPDX-License-Identifier: MIT
"""Unit tests for how the run recorder reports prerequisite gaps.

Error/skip invariant: the matrix skips only when the runtime probe
finds no container engine and no engine override is set; every other
prerequisite gap past that probe — a failed fetch of the pinned kas, a
wrapper-script version disagreeing with the pin, an installed kas
disagreeing with the pin, an engine override naming a missing binary,
or a direct-mode override without kas on PATH — surfaces as an error.
The prerequisite probes run inside the recorder's first invocation, so
the invariant is asserted here against the recorder itself.
"""

import pytest

from tests.integration import conftest, kas_env
from tests.integration.conftest import KasRunRecorder


def _raise(exc):
    def raiser(*args, **kwargs):
        raise exc

    return raiser


#: A fixed test pin. The version-tie tests below must never read the
#: live ``kas-version.txt``: if the tracked pin ever equalled the
#: injected mismatching version, the tie would pass and ``invoke()``
#: would fall through to the build path.
TEST_PIN = "7.7"


@pytest.fixture(autouse=True)
def _pin_fixed_and_build_path_closed(monkeypatch):
    """Make the build path structurally unreachable from this module.

    A prerequisite test whose version tie accidentally passed would
    otherwise fall through to ``ensure_fixture_layer()`` (real git) and
    ``_stream()`` (a real build); both are wired to fail here, and the
    pin is fixed to *TEST_PIN* so no tie can hinge on the live pin file.
    """
    monkeypatch.setattr(kas_env, "kas_pin", lambda *a, **k: TEST_PIN)
    monkeypatch.setattr(
        kas_env,
        "ensure_fixture_layer",
        _raise(AssertionError("prerequisite tests must not create the fixture layer")),
    )
    monkeypatch.setattr(
        conftest.KasRunRecorder,
        "_stream",
        _raise(AssertionError("prerequisite tests must not stream a build")),
    )


def test_clone_failure_surfaces_as_an_error(monkeypatch):
    monkeypatch.setattr(
        kas_env,
        "ensure_kas_checkout",
        _raise(kas_env.KasFetchError("git clone https://example.invalid failed")),
    )
    recorder = KasRunRecorder("podman")
    with pytest.raises(kas_env.KasFetchError, match="git clone"):
        recorder.invoke("cold")


def test_wrapper_version_disagreeing_with_the_pin_surfaces_as_an_error(
    tmp_path, monkeypatch
):
    wrapper = tmp_path / "kas-container"
    wrapper.write_text('KAS_CONTAINER_SCRIPT_VERSION="6.0"\n')
    monkeypatch.setattr(kas_env, "KAS_CONTAINER", wrapper)
    monkeypatch.setattr(kas_env, "ensure_kas_checkout", lambda *a, **k: None)
    recorder = KasRunRecorder("podman")
    with pytest.raises(RuntimeError, match="6.0"):
        recorder.invoke("cold")


def test_installed_kas_disagreeing_with_the_pin_surfaces_as_an_error(monkeypatch):
    fetched = []
    monkeypatch.setattr(kas_env, "ensure_kas_checkout", lambda *a, **k: fetched.append(1))
    monkeypatch.setattr(kas_env, "direct_kas_version", lambda *a, **k: "6.0")
    recorder = KasRunRecorder(kas_env.KAS_DIRECT)
    with pytest.raises(RuntimeError, match="6.0"):
        recorder.invoke("cold")
    assert fetched == [], "direct mode must not fetch a kas checkout"


def test_override_without_kas_on_path_surfaces_as_an_error(monkeypatch):
    fetched = []
    monkeypatch.setattr(kas_env, "ensure_kas_checkout", lambda *a, **k: fetched.append(1))
    monkeypatch.setattr(kas_env, "direct_kas_version", lambda *a, **k: None)
    recorder = KasRunRecorder(kas_env.KAS_DIRECT)
    with pytest.raises(RuntimeError, match="no kas executable is on PATH"):
        recorder.invoke("cold")
    assert fetched == [], "direct mode must not fetch a kas checkout"


def test_no_engine_is_the_only_prerequisite_gap_that_skips(monkeypatch):
    monkeypatch.setattr(kas_env, "detect_container_runtime", lambda: None)
    monkeypatch.setattr(kas_env, "engine_override_gap", lambda *a, **k: None)
    with pytest.raises(pytest.skip.Exception):
        conftest.container_runtime.__wrapped__()


def test_engine_override_naming_a_missing_binary_errors(monkeypatch):
    # Ticket #182 criterion 5: the matrix skips only when the probe finds
    # no engine and no engine override is set — a mis-set override names
    # a broken runner setup and must fail, never quietly skip green.
    monkeypatch.setattr(kas_env, "detect_container_runtime", lambda: None)
    monkeypatch.setattr(
        kas_env,
        "engine_override_gap",
        lambda *a, **k: "KAS_CONTAINER_ENGINE=podman names no binary on PATH",
    )
    with pytest.raises(RuntimeError, match="KAS_CONTAINER_ENGINE"):
        conftest.container_runtime.__wrapped__()
