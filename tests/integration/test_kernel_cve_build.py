# SPDX-License-Identifier: MIT
"""Real kernel/module packaging and deployed VEX, with a tiny synthetic CVE DB.

Run independently with:
    pytest -m integration tests/integration/test_kernel_cve_build.py
The normal R1-R5 profile keeps CVE filtering off. This profile exercises it
without fetching the full CVEProject repository or mocking source collection.
"""

import json
from types import SimpleNamespace

import pytest

from tests.integration import document_compare, kas_env
from tests.integration.conftest import KasRunRecorder

pytestmark = pytest.mark.integration

CONFIG = "tests/integration/kas/kernel-cve.yml"
REVISION_ONE = "0000000000000000000000000000000000000001"
REVISION_TWO = "0000000000000000000000000000000000000002"
EXCLUDED = "CVE-2099-0001"
PATCHED = "CVE-2099-0008"
IGNORED = "CVE-2099-0009"
ADDED = "CVE-2099-0011"
RETAINED = {f"CVE-2099-{number:04d}" for number in (2, 3, 4, 5, 6, 7, 10)}
CHILD_VEX = "harness-kernel-child.cyclonedx.vex.json"
CHILD_SBOM = "harness-kernel-child.cyclonedx.bom.json"
VEX_LINK = "current.cyclonedx.vex.json"


@pytest.fixture(scope="module")
def kernel_cve_runs(container_runtime):
    recorder = KasRunRecorder(container_runtime)
    results = {}
    for name, enabled, revision in (
        ("disabled", "0", REVISION_ONE),
        ("enabled", "1", REVISION_ONE),
        ("updated", "1", REVISION_TWO),
        ("disabled-again", "0", REVISION_ONE),
    ):
        record = recorder.invoke(
            "kernel-cve-" + name, config=CONFIG,
            extra_env={"CYCLONEDX_VEX_ADD_KERNEL_CVE": enabled,
                       "KERNEL_CVE_TEST_DB_REVISION": revision},
        )
        capture = kas_env.WORKSPACE / "kernel-cve-evidence" / name
        capture.mkdir(parents=True, exist_ok=True)
        (capture / "build.log").write_text(record.log)
        assert record.returncode == 0, (
            f"kernel CVE {name} build failed:\n{record.output_tail}")
        paths = list((record.build.build_dir / "tmp/cyclonedx/pn").glob(
            "*/linux-yocto.kernel-cve-evidence.json"))
        assert len(paths) == 1, (
            f"expected one kernel packaging evidence file, got {paths};\n{record.output_tail}")
        evidence = json.loads(paths[0].read_text())
        documents = record.documents
        child_vex = documents.document(CHILD_VEX, "included image VEX")
        linked_vex = documents.document(VEX_LINK, "current image VEX")
        # Capture immediately: later profiles reuse the same deploy paths.
        for filename, data in (("bom.json", documents.sbom), ("vex.json", documents.vex),
                               (CHILD_VEX, child_vex), ("packaging.json", evidence)):
            (capture / filename).write_text(json.dumps(data, indent=2))
        results[name] = SimpleNamespace(record=record, documents=documents, evidence=evidence,
                                        child_vex=child_vex, linked_vex=linked_vex)
    return results


def statements(vex):
    return {entry["id"]: entry for entry in vex["vulnerabilities"]
            if entry["id"].startswith("CVE-2099-")}


def test_kernel_and_module_have_real_packaging_debug_evidence(kernel_cve_runs):
    for run in kernel_cve_runs.values():
        evidence = run.evidence
        assert evidence["debug_info"] and evidence["dummy_module"], evidence
        assert evidence["vmlinux_records"] and evidence["main_source_present"], evidence
        assert evidence["dummy_records"] and evidence["dummy_source_present"], evidence
        assert evidence["fixture_sources_exist"], evidence


def test_disabled_filter_adds_no_database_task_or_automatic_assessment(kernel_cve_runs):
    for name in ("disabled", "disabled-again"):
        run = kernel_cve_runs[name]
        delivered = run.record.reran_tasks | kas_env.setscene_restored_tasks(run.record.log)
        assert not any("/cyclonedx-cvelist-native.bb:" in task for task in delivered)
        assert set(statements(run.documents.vex)) == {PATCHED, IGNORED}
        assert set(statements(run.child_vex)) == {PATCHED, IGNORED}
        assert run.linked_vex == run.documents.vex


def test_only_uncompiled_c_case_is_automatically_excluded(kernel_cve_runs):
    run = kernel_cve_runs["enabled"]
    assert not run.evidence["database_in_graph"]
    assert EXCLUDED in statements(run.child_vex)
    cves = statements(run.documents.vex)
    assert set(cves) == {EXCLUDED, PATCHED, IGNORED}
    assert RETAINED.isdisjoint(cves)
    analysis = cves[EXCLUDED]["analysis"]
    assert analysis["state"] == "not_affected"
    assert analysis["justification"] == "code_not_present"


def test_patch_and_explicit_recipe_decisions_take_precedence(kernel_cve_runs):
    for run in kernel_cve_runs.values():
        cves = statements(run.documents.vex)
        assert cves[PATCHED]["analysis"]["state"] == "resolved"
        assert cves[IGNORED]["analysis"]["state"] == "not_affected"
        assert cves[IGNORED]["analysis"].get("justification") != "code_not_present"
        assert "CVE-2099-0007" not in cves  # Explicit Unpatched must not be excluded.


def test_kernel_assessments_cover_all_components_once_and_resolve(kernel_cve_runs):
    for name in ("enabled", "updated"):
        run = kernel_cve_runs[name]
        cves = statements(run.documents.vex)
        expected = {affect["ref"] for affect in cves[PATCHED]["affects"]}
        actual = [affect["ref"] for affect in cves[EXCLUDED]["affects"]]
        assert len(expected) >= 2 and set(actual) == expected
        assert len(actual) == len(set(actual))
        sbom = run.documents.sbom
        serial = sbom["serialNumber"].removeprefix("urn:uuid:")
        purls = {component["bom-ref"]: component.get("purl", "") for component in sbom["components"]}
        for ref in actual:
            assert ref.startswith(f"urn:cdx:{serial}/1#")
            assert purls[ref.rsplit("#", 1)[1]].startswith("pkg:generic/")
        ids = [entry["id"] for entry in run.documents.vex.get("vulnerabilities", [])
               if entry["id"].startswith("CVE-2099-")]
        assert len(ids) == len(set(ids))


def test_filtering_leaves_image_sbom_unchanged(kernel_cve_runs):
    sboms = [document_compare.canonicalize({"sbom": run.documents.sbom,
                                          "vex": run.documents.vex})["sbom"]
             for run in kernel_cve_runs.values()]
    for sbom in sboms[1:]:
        assert document_compare.first_difference(sboms[0], sbom) is None


def test_database_revision_refreshes_both_vex_files_without_rebuilding_kernel_or_images(kernel_cve_runs):
    before, after = kernel_cve_runs["enabled"], kernel_cve_runs["updated"]
    assert ADDED not in statements(before.documents.vex)
    assert set(statements(after.documents.vex)) == {EXCLUDED, PATCHED, IGNORED, ADDED}
    assert ADDED in statements(after.child_vex)
    for name in (kas_env.SBOM_NAME, CHILD_SBOM):
        assert before.record.checksums[name] == after.record.checksums[name]
    tasks = after.record.reran_tasks
    delivered = tasks | kas_env.setscene_restored_tasks(after.record.log)
    for recipe_task in ("cyclonedx-cvelist-native.bb:do_populate_sysroot",
                        "harness-kernel-child.bb:do_deploy_cyclonedx",
                        "core-image-minimal.bb:do_deploy_cyclonedx"):
        assert any(task.endswith("/" + recipe_task) for task in delivered), after.record.output_tail
    assert not any("/linux-yocto_" in task and task.endswith((":do_populate_cyclonedx", ":do_compile"))
                   for task in tasks), after.record.output_tail
    assert not any(task.rsplit(":", 1)[-1].startswith(("do_rootfs", "do_image"))
                   for task in tasks), after.record.output_tail


def test_kernel_filter_documents_match_cyclonedx_schema(kernel_cve_runs, cyclonedx_validator):
    for run in kernel_cve_runs.values():
        cyclonedx_validator.validate(run.documents.sbom)
        cyclonedx_validator.validate(run.documents.vex)
        cyclonedx_validator.validate(run.child_vex)
