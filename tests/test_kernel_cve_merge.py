# SPDX-License-Identifier: MIT
"""Kernel CVE filtering results mapped onto a rendered VEX document."""

from copy import deepcopy

import meta_cyclonedx

from helpers import document, pkg

SERIAL = "bbbb0000-0000-4000-8000-000000000000"
PREFIX = f"urn:cdx:{SERIAL}/1#"


def kernel_sbom():
    return document(SERIAL, components=[
        pkg("linux_kernel", "6.12.1", "ref-k1", purl="pkg:generic/linux-kernel@6.12.1"),
        pkg("linux", "6.12.1", "ref-k2", purl="pkg:github/example/linux@6.12.1"),
        pkg("other", "6.12.1", "ref-other", purl="pkg:yocto/core/linux-yocto@6.12.1"),
    ], dependencies=[])


def test_statements_use_supplied_refs_not_package_urls():
    vex = {"vulnerabilities": []}
    refs = (ref for ref in ("ref-k2", "ref-k1", "ref-k2"))
    added = meta_cyclonedx.merge_kernel_cves(
        kernel_sbom(), vex, refs, {"CVE-2024-1": "file never compiled"})

    assert added == 1
    statement, = vex["vulnerabilities"]
    assert statement["id"] == "CVE-2024-1"
    assert statement["analysis"] == {
        "state": "not_affected",
        "justification": "code_not_present",
        "detail": "file never compiled",
    }
    assert statement["affects"] == [{"ref": PREFIX + "ref-k1"}, {"ref": PREFIX + "ref-k2"}]


def test_pairs_the_vex_already_covers_are_skipped():
    existing = [
        {"id": "CVE-2024-1", "analysis": {"state": "resolved"},
         "affects": [{"ref": PREFIX + "ref-k1"}]},
        {"id": "CVE-2024-2", "analysis": {"state": "in_triage"},
         "affects": [{"ref": PREFIX + "ref-k1"}, {"ref": PREFIX + "ref-k2"}]},
    ]
    vex = {"vulnerabilities": deepcopy(existing)}
    added = meta_cyclonedx.merge_kernel_cves(
        kernel_sbom(), vex, ["ref-k1", "ref-k2"],
        {cve_id: "not compiled" for cve_id in ("CVE-2024-1", "CVE-2024-2", "CVE-2024-3")})

    assert added == 2
    assert vex["vulnerabilities"][:2] == existing
    by_id = {statement["id"]: statement["affects"] for statement in vex["vulnerabilities"][2:]}
    assert by_id == {
        "CVE-2024-1": [{"ref": PREFIX + "ref-k2"}],
        "CVE-2024-3": [{"ref": PREFIX + "ref-k1"}, {"ref": PREFIX + "ref-k2"}],
    }


def test_nothing_is_added_without_kernel_refs():
    vex = {}
    added = meta_cyclonedx.merge_kernel_cves(
        kernel_sbom(), vex, (), {"CVE-2024-1": "not compiled"})

    assert added == 0
    assert vex == {}
