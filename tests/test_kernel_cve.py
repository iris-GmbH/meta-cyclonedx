# SPDX-License-Identifier: MIT
"""Kernel exclusions: ambiguous or incomplete evidence must retain the CVE."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import textwrap
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest

import meta_cyclonedx
from meta_cyclonedx_kernel import (SourcePaths, compiled_source_paths, find_exclusions,
                                   read_kernel_cve_facts, uncompiled_c_files)


@pytest.fixture
def kernel(tmp_path):
    source, build, db = [tmp_path / name for name in ("source", "build", "db")]
    for root in (source, build, db):
        root.mkdir()
    for name in ("present.c", "absent.c", "other.c", "header.h", "entry.S", "entry.s"):
        path = source / "drivers" / name
        path.parent.mkdir(exist_ok=True)
        path.touch()
    mapper = SourcePaths([str(source), str(build)], "linux-test-6.6.1", "/usr/src/kernel",
                         f"-fdebug-prefix-map={source}=/debug/source "
                         f"-ffile-prefix-map={build}=/debug/build")
    return SimpleNamespace(source=source, build=build, db=db, mapper=mapper,
                           compiled={"linux-test-6.6.1/drivers/present.c"},
                           matcher=SimpleNamespace(Version=str,
                                                   get_cpe_applicability=lambda record, version: (True,)),
                           logs=[])


def record(kernel, number=1, files=None):
    cve_id = f"CVE-2026-{number:04d}"
    data = {
        "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED"},
        "containers": {"cna": {
            "affected": [{"vendor": "Linux", "product": "Linux",
                          "programFiles": files if files is not None else ["drivers/absent.c"]}],
            "cpeApplicability": [{"nodes": [{"cpeMatch": [{
                "vulnerable": True, "versionStartIncluding": "6.6.0",
                "versionEndExcluding": "6.6.10",
            }]}]}],
        }},
    }
    (kernel.db / f"{cve_id}.json").write_text(json.dumps(data))
    return cve_id, data


def save(kernel, cve_id, data):
    (kernel.db / f"{cve_id}.json").write_text(json.dumps(data))


def exclusions(kernel, protected=(), version="6.6.1+git123"):
    log = lambda *entry: kernel.logs.append(entry)
    compiled = compiled_source_paths(kernel.compiled, kernel.mapper, log)
    if not compiled:
        return {}
    uncompiled = uncompiled_c_files(compiled, kernel.mapper)
    return find_exclusions(kernel.db, uncompiled, version, kernel.matcher, protected, log)


def test_present_absent_and_multiple_c_files(kernel):
    absent, _ = record(kernel)
    record(kernel, 2, ["drivers/present.c"])
    record(kernel, 3, ["drivers/absent.c", "drivers/present.c"])
    both_absent, _ = record(kernel, 4, ["drivers/absent.c", "drivers/other.c"])
    assert set(exclusions(kernel)) == {absent, both_absent}


@pytest.mark.parametrize("files", [
    [], ["drivers/header.h"], ["drivers/entry.S"], ["drivers/entry.s"],
    ["drivers/absent.c", "drivers/header.h"], ["drivers/unknown.c"],
    ["absent.c"], ["drivers/*.c"], ["drivers/../drivers/absent.c"],
    ["./drivers/absent.c"], ["drivers//absent.c"], ["drivers"],
    ["/usr/src/kernel/drivers/absent.c"], [None], "drivers/absent.c",
])
def test_unsupported_affected_paths_are_retained(kernel, files):
    record(kernel, files=files)
    assert exclusions(kernel) == {}


@pytest.mark.parametrize("path", [
    "drivers/present.c", "linux-test-6.6.1/drivers/present.c",
    "/usr/src/kernel/drivers/present.c", "/debug/source/drivers/present.c",
])
def test_known_source_prefixes(kernel, path):
    record(kernel, files=["drivers/present.c"])
    kernel.compiled = {path}
    assert exclusions(kernel) == {}
    assert kernel.logs == []


def test_absolute_source_and_generated_build_paths(kernel):
    generated = kernel.build / "generated.c"
    generated.touch()
    record(kernel, files=["generated.c"])
    for path in (str(generated), "/debug/build/generated.c", "linux-test-6.6.1/generated.c"):
        kernel.compiled = {str(kernel.source / "drivers/present.c"), path}
        assert exclusions(kernel) == {}
        assert kernel.logs == []
    kernel.compiled = {str(kernel.source / "drivers/present.c")}
    assert len(exclusions(kernel)) == 1


@pytest.mark.parametrize("compiled", [set(), {"unknown-prefix/drivers/present.c"},
                                       {"/unmapped/drivers/present.c"},
                                       {"linux-test-6.6.1/drivers/present.c", "/unmapped/file.h"}])
def test_empty_or_unmapped_debug_sources_disable_all_exclusions(kernel, compiled):
    record(kernel)
    kernel.compiled = compiled
    assert exclusions(kernel) == {}
    assert kernel.logs[0][0] == "warn"


def test_ambiguous_source_build_file_is_retained(kernel):
    (kernel.build / "drivers").mkdir()
    (kernel.build / "drivers/absent.c").touch()
    record(kernel)
    assert exclusions(kernel) == {}


def test_ambiguous_compiled_path_disables_all_exclusions(kernel):
    (kernel.build / "drivers").mkdir()
    (kernel.build / "drivers/present.c").touch()
    record(kernel)
    assert exclusions(kernel) == {}
    assert kernel.logs[0][0] == "warn"


def test_compiled_symlink_alias_keeps_original_affected(kernel):
    (kernel.source / "alias.c").symlink_to(kernel.source / "drivers/absent.c")
    kernel.compiled.add("linux-test-6.6.1/alias.c")
    record(kernel)
    assert exclusions(kernel) == {}


def test_multiple_affected_entries_require_complete_c_metadata(kernel):
    cve_id, data = record(kernel)
    data["containers"]["cna"]["affected"].append({"vendor": "Linux", "product": "Linux"})
    save(kernel, cve_id, data)
    assert exclusions(kernel) == {}


def test_adp_paths_are_not_overlooked(kernel):
    cve_id, data = record(kernel)
    data["containers"]["adp"] = [{"affected": [{
        "vendor": "Linux", "product": "Linux", "programFiles": ["drivers/header.h"]}]}]
    save(kernel, cve_id, data)
    assert exclusions(kernel) == {}


def supplier_adp(product_vendor="Siemens", adp_type="supplier", files=None):
    entry = {"vendor": product_vendor, "product": "Device - GNU/Linux subsystem",
             "versions": [{"status": "affected", "version": "0", "lessThan": "*", "versionType": "custom"}],
             "defaultStatus": "unknown"}
    if product_vendor == "Linux":
        entry.update(product="Linux", programFiles=files or ["drivers/header.h"])
    return {"x_adpType": adp_type, "affected": [entry]}


def test_supplier_adp_for_own_product_does_not_block_exclusion(kernel):
    cve_id, data = record(kernel)
    data["containers"]["adp"] = [supplier_adp()]
    save(kernel, cve_id, data)
    assert list(exclusions(kernel)) == [cve_id]


def test_supplier_adp_naming_linux_files_is_still_checked(kernel):
    cve_id, data = record(kernel)
    data["containers"]["adp"] = [supplier_adp("Linux")]
    save(kernel, cve_id, data)
    assert exclusions(kernel) == {}


def test_non_supplier_adp_for_other_product_still_retains_cve(kernel):
    cve_id, data = record(kernel)
    data["containers"]["adp"] = [supplier_adp(adp_type=None)]
    save(kernel, cve_id, data)
    assert exclusions(kernel) == {}


@pytest.mark.parametrize("state", ["REJECTED", "RESERVED", None])
def test_unpublished_or_unknown_metadata_retains_cve(kernel, state):
    cve_id, data = record(kernel)
    data["cveMetadata"]["state"] = state
    save(kernel, cve_id, data)
    assert exclusions(kernel) == {}


def test_duplicate_records_do_not_exclude(kernel):
    cve_id, data = record(kernel)
    duplicate = kernel.db / "duplicate"
    duplicate.mkdir()
    (duplicate / f"{cve_id}.json").write_text(json.dumps(data))
    assert exclusions(kernel) == {}


def test_invalid_json_does_not_prevent_other_exclusions(kernel):
    valid_id, _ = record(kernel)
    (kernel.db / "CVE-2026-0002.json").write_text("not JSON")
    assert set(exclusions(kernel)) == {valid_id}
    assert "cannot read CVE record" in kernel.logs[0][1]


def test_invalid_version_metadata_does_not_prevent_other_exclusions(kernel):
    invalid_id, _ = record(kernel)
    valid_id, _ = record(kernel, 2)

    def match_version(data, version):
        if data["cveMetadata"]["cveId"] == invalid_id:
            raise ValueError("invalid version range")
        return (True,)

    kernel.matcher.get_cpe_applicability = match_version
    assert set(exclusions(kernel)) == {valid_id}
    assert "cannot match CVE version metadata" in kernel.logs[0][1]


@pytest.mark.parametrize("matched", [False, None])
def test_unaffected_or_unknown_versions_are_retained(kernel, matched):
    record(kernel)
    kernel.matcher.get_cpe_applicability = lambda record, version: (matched,)
    assert exclusions(kernel) == {}


def test_invalid_version_retains_assessments(kernel):
    record(kernel)
    kernel.matcher.Version = Mock(side_effect=ValueError)
    assert exclusions(kernel) == {}
    assert kernel.logs[0][0] == "warn"


def class_function(name, namespace):
    """Execute the production BitBake adapter without requiring BitBake."""
    path = Path(__file__).resolve().parents[1] / "classes/cyclonedx-export.bbclass"
    lines = path.read_text().splitlines(keepends=True)
    task_header = f"python {name}() {{\n"
    start = next(i for i, line in enumerate(lines)
                 if line.startswith(f"def {name}(") or line == task_header)
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or lines[end][0].isspace()):
        end += 1
    if lines[start] == task_header:
        lines[start] = f"def {name}(d):\n"
    exec(compile("\n" * start + "".join(lines[start:end]), str(path), "exec"), namespace)
    return namespace[name]


@pytest.mark.parametrize("scanner,spdx3", [(False, False), (True, False), (True, True)],
                         ids=["kernel-only", "with-yocto-report", "with-spdx3-ratings"])
def test_checked_vex_publishes_kernel_assessments(tmp_path, scanner, spdx3):
    bb = Mock()
    bb.data.inherits_class.side_effect = lambda name, d: (
        name == "image" or (scanner and name == "sbom-cve-check"))
    bb.utils.mkdirhier.side_effect = lambda path: Path(path).mkdir(parents=True, exist_ok=True)
    kernel_cve, scanner_cve = "CVE-2099-0001", "CVE-2099-0002"
    namespace = {"bb": bb, "os": os,
                 "cyclonedx_kernel_not_affected": lambda d, facts: {kernel_cve: "not compiled"}}
    for helper in ("cyclonedx_kernel_cve_enabled", "cyclonedx_checked_vex_enabled",
                   "_cyclonedx_renderer", "_cyclonedx_log", "read_json", "write_json"):
        class_function(helper, namespace)
    check = class_function("do_cyclonedx_sbom_cve_check", namespace)
    values = {
        "CYCLONEDX_VEX_ADD_KERNEL_CVE": "1",
        "CYCLONEDX_IMAGEDATA": str(tmp_path / "images"),
        "SSTATE_PKGARCH": "qemux86_64", "PN": "image",
        "CYCLONEDX_SBOM_CVE_CHECK_DEPLOYDIR": str(tmp_path / "deploy"),
        "CYCLONEDX_SBOM_CVE_CHECK_IMAGEDATA_WORKDIR": str(tmp_path / "checked"),
        "CYCLONEDX_EXPORT_SBOM_CVE_CHECK_VEX": "checked.vex.json",
        "CYCLONEDX_EXPORT_VEX_LINK": "image.vex.json",
        "DEPLOY_DIR_IMAGE": str(tmp_path), "IMAGE_LINK_NAME": "image",
    }
    imagedata = tmp_path / "images/qemux86_64/image"
    imagedata.mkdir(parents=True)
    write_json = namespace["write_json"]
    write_json(imagedata / "bom.json", {
        "serialNumber": "urn:uuid:aaaa0000-0000-4000-8000-000000000000",
        "components": [
            {"bom-ref": "kernel", "purl": "pkg:yocto/linux-yocto@7.2.8"},
            {"bom-ref": "kernel-alias", "purl": "pkg:yocto/linux-yocto@7.2.8"},
            {"bom-ref": "other", "purl": "pkg:yocto/linux-yocto-tools@7.2.8"},
        ],
    })
    write_json(imagedata / "vex.json", {"vulnerabilities": []})
    write_json(imagedata / "kernel-cve.json", {"linux-yocto": {}})
    exports = {}
    if scanner:
        exports["SBOM_CVE_CHECK_EXPORT_CVECHECK"] = ".yocto.json"
        write_json(tmp_path / "image.yocto.json", {"package": [{"name": "linux-yocto", "issue": [
            {"id": scanner_cve, "status": "Patched", "detail": "fixed-by-backport"},
        ]}]})
    if spdx3:
        exports["SBOM_CVE_CHECK_EXPORT_SPDX3"] = ".spdx.json"
        write_json(tmp_path / "image.spdx.json", {"@graph": [
            {"type": "security_Vulnerability", "spdxId": "urn:vuln:kernel",
             "externalIdentifier": [{"externalIdentifierType": "cve", "identifier": kernel_cve}]},
            {"type": "security_CvssV3VulnAssessmentRelationship", "from": "urn:vuln:kernel",
             "security_score": 7.5},
        ]})
    if exports:
        values["SBOM_CVE_CHECK_EXPORT_VARS"] = " ".join(exports)

    check(SimpleNamespace(getVar=values.get, getVarFlag=lambda name, flag: exports[name]))

    deployed = namespace["read_json"](tmp_path / "deploy/image.vex.json")
    statements = {v["id"]: v for v in deployed["vulnerabilities"]}
    expected = {kernel_cve: "not_affected"}
    if scanner:
        expected[scanner_cve] = "resolved"
    assert {cve: v["analysis"]["state"] for cve, v in statements.items()} == expected
    assert statements[kernel_cve]["affects"] == [
        {"ref": "urn:cdx:aaaa0000-0000-4000-8000-000000000000/1#kernel"},
        {"ref": "urn:cdx:aaaa0000-0000-4000-8000-000000000000/1#kernel-alias"},
    ]
    assert statements[kernel_cve].get("ratings") == (
        [{"score": 7.5, "method": "CVSSv3"}] if spdx3 else None)


def test_provider_detection_includes_default_kernel_but_not_modules():
    detect = class_function("cyclonedx_is_kernel", {})
    assert detect(Mock(getVar=lambda name: "linux-test virtual/kernel"))
    assert not detect(Mock(getVar=lambda name: "kernel-module-foo"))


@pytest.mark.parametrize("enabled,provides", [("0", "virtual/kernel"),
                                             ("1", "kernel-module-foo")])
def test_disabled_or_non_kernel_filter_has_no_database_dependency(enabled, provides):
    namespace = {"os": os, "bb": Mock()}
    namespace["bb"].data.inherits_class.return_value = False
    class_function("cyclonedx_is_kernel", namespace)
    class_function("cyclonedx_kernel_cve_enabled", namespace)
    configure = class_function("configure_kernel_cve_filter", namespace)
    values = {"CYCLONEDX_VEX_ADD_KERNEL_CVE": enabled, "PROVIDES": provides}
    d = Mock(getVar=values.get)
    configure(d)
    d.appendVarFlag.assert_not_called()
    namespace["bb"].fatal.assert_not_called()


def test_enabled_filter_tracks_matcher_in_assessment_signature(tmp_path):
    def fatal(message):
        raise RuntimeError(message)

    namespace = {"os": os, "bb": Mock()}
    namespace["bb"].fatal.side_effect = fatal
    class_function("cyclonedx_is_kernel", namespace)
    class_function("cyclonedx_kernel_cve_enabled", namespace)
    configure = class_function("configure_kernel_cve_filter", namespace)
    values = {"CYCLONEDX_VEX_ADD_KERNEL_CVE": "1", "PROVIDES": "virtual/kernel",
              "COREBASE": str(tmp_path), "CYCLONEDX_LAYERDIR": "/layer"}
    d = Mock(getVar=values.get)
    namespace["bb"].data.inherits_class.return_value = False
    configure(d)
    d.appendVar.assert_called_once_with("PACKAGEFUNCS", " package_kernel_uncompiled")
    kernel_module = "${CYCLONEDX_LAYERDIR}/lib/meta_cyclonedx_kernel.py:True"
    d.appendVarFlag.assert_any_call("do_package", "vardeps", " CVE_STATUS")
    d.appendVarFlag.assert_any_call(
        "do_package", "file-checksums", f" {kernel_module} ${{CYCLONEDX_LAYERDIR}}/lib/meta_cyclonedx.py:True")
    d.appendVarFlag.assert_any_call("do_populate_cyclonedx", "file-checksums", f" {kernel_module}")
    d.reset_mock()
    values["PROVIDES"] = "image-test"
    namespace["bb"].data.inherits_class.return_value = True
    with pytest.raises(RuntimeError, match="requires an OE-Core revision"):
        configure(d)
    d.appendVarFlag.assert_not_called()
    script = tmp_path / "scripts/contrib/improve_kernel_cve_report.py"
    script.parent.mkdir(parents=True)
    script.touch()
    configure(d)
    flags = {}
    for task, flag, value in (call.args for call in d.appendVarFlag.call_args_list):
        assert task == "do_cyclonedx_sbom_cve_check"
        flags.setdefault(flag, set()).update(value.split())
    assert flags == {
        "file-checksums": {f"{script}:True", "${CYCLONEDX_LAYERDIR}/lib/meta_cyclonedx_kernel.py:True"},
    }
    d.appendVar.assert_not_called()  # No recipe-wide DEPENDS edge.


def test_recipe_collection_protects_patches_and_explicit_unpatched_ids(monkeypatch):
    oe = ModuleType("oe")
    oe.cve_check = ModuleType("oe.cve_check")
    oe.cve_check.get_patched_cves = lambda d: {
        "CVE-2026-0001-0001": {"abbrev-status": "Patched", "status": "fixed"},
        "CVE-2026-0002": {"abbrev-status": "Unpatched", "status": "unpatched"},
    }
    oe.purl = ModuleType("oe.purl")
    oe.purl.get_base_purl = lambda d: "pkg:yocto/linux@6.6.1"
    for name, module in (("oe", oe), ("oe.cve_check", oe.cve_check), ("oe.purl", oe.purl)):
        monkeypatch.setitem(sys.modules, name, module)
    values = {"PN": "linux-test", "BPN": "linux-test", "CVE_PRODUCT": "linux linux-alias",
              "CVE_VERSION": "6.6.1", "PROVIDES": "linux-test virtual/kernel",
              "CYCLONEDX_VEX_ADD_KERNEL_CVE": "1", "CYCLONEDX_PNDATA_WORKDIR": "/pn",
              "CYCLONEDX_SBOM_SERIAL_PLACEHOLDER": "<SBOM_SERIAL>"}
    d = Mock(getVar=values.get, getVarFlags=lambda name: {"CVE-2026-0003": "unpatched"})
    namespace = {
        "os": os, "bb": Mock(), "_cyclonedx_log": lambda *args: None,
        "_cyclonedx_renderer": lambda d: meta_cyclonedx,
        "get_custom_properties": lambda d: None, "get_recipe_dependencies": lambda d: [],
        "collect_kernel_cve_facts": Mock(return_value={"version": "6.6.1"}), "write_json": Mock(),
    }
    class_function("cyclonedx_is_kernel", namespace)
    class_function("cyclonedx_kernel_cve_enabled", namespace)
    path = Path(__file__).resolve().parents[1] / "classes/cyclonedx-export.bbclass"
    text = path.read_text().split("python do_populate_cyclonedx() {\n", 1)[1].split("\n}", 1)[0]
    exec("def collect(d):\n" + textwrap.indent(textwrap.dedent(text), "    "), namespace)
    namespace["collect"](d)
    namespace["collect_kernel_cve_facts"].assert_called_once_with(
        d, "6.6.1", {"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"})
    fragment = namespace["write_json"].call_args.args[1]
    assert fragment["kernel_cve"] == {"version": "6.6.1"}
    cves = fragment["cves"]
    assert len(cves) == 1
    assert cves[0]["id"] == "CVE-2026-0001"
    assert len(cves[0]["affects"]) == 2


@pytest.fixture
def adapter(kernel, tmp_path, monkeypatch):
    # Stub only the version API at the OE boundary; run the production filter,
    # and both adapter stages, including dynamically loading the source module.
    corebase = tmp_path / "core"
    contrib = corebase / "scripts/contrib"
    contrib.mkdir(parents=True)
    (contrib / "improve_kernel_cve_report.py").write_text(
        "Version = str\ndef get_cpe_applicability(record, version):\n    return (True,)\n")
    (kernel.build / ".config").write_text("CONFIG_DEBUG_INFO=y\nCONFIG_DEBUG_INFO_DWARF4=y\n")
    values = {
        "PKGDESTWORK": str(tmp_path / "pkgdata"), "CVE_VERSION": "6.6.1",
        "COREBASE": str(corebase), "CYCLONEDX_LAYERDIR": str(Path(__file__).resolve().parents[1]),
        "S": str(kernel.source), "B": str(kernel.build), "BP": "linux-test-6.6.1",
        "KERNEL_SRC_PATH": "/usr/src/kernel", "CYCLONEDX_KERNEL_CVE_DB_DIR": str(kernel.db),
    }
    oe = ModuleType("oe")
    oe.package = ModuleType("oe.package")
    oe.cve_check = ModuleType("oe.cve_check")
    oe.cve_check.get_patched_cves = lambda d: {}
    monkeypatch.setitem(sys.modules, "oe.cve_check", oe.cve_check)
    reader = Mock(return_value={"boot/vmlinux-6.6.1": list(kernel.compiled)})
    oe.package.read_debugsources_info = reader
    monkeypatch.setitem(sys.modules, "oe", oe)
    monkeypatch.setitem(sys.modules, "oe.package", oe.package)
    bb = Mock()

    def fatal(message):
        raise RuntimeError(message)

    bb.fatal.side_effect = fatal
    namespace = {"os": os, "bb": bb,
                 "_cyclonedx_log": lambda *entry: kernel.logs.append(entry)}
    class_function("load_kernel_cve_module", namespace)
    class_function("kernel_cve_filter_prerequisite_error", namespace)
    class_function("get_kernel_compiled_sources", namespace)
    class_function("_cyclonedx_renderer", namespace)
    class_function("write_json", namespace)
    package = class_function("package_kernel_uncompiled", namespace)
    collect = class_function("collect_kernel_cve_facts", namespace)
    match = class_function("cyclonedx_kernel_not_affected", namespace)
    d = Mock(getVar=values.get, getVarFlags=lambda name: {})
    pkgdata = Path(values["PKGDESTWORK"])
    pkgdata.mkdir()

    def collect_facts(protected=()):
        return collect(d, "6.6.1", set(protected))

    def assess():
        package(d)
        if not (pkgdata / "kernel-uncompiled.json").exists():
            return []
        return list(match(d, collect_facts()))

    return SimpleNamespace(assess=assess, package=lambda: package(d), collect=collect_facts,
                           match=lambda facts: match(d, facts), values=values, bb=bb, reader=reader,
                           script=contrib / "improve_kernel_cve_report.py")


def test_image_assesses_new_database_from_restored_package(kernel, adapter, tmp_path):
    protected_id, _ = record(kernel, 1)
    eligible_id, _ = record(kernel, 2)
    record(kernel, 3, files=["drivers/present.c"])
    adapter.package()
    fresh = tmp_path / "fresh/pkgdata"
    shutil.copytree(adapter.values["PKGDESTWORK"], fresh)
    adapter.values["PKGDESTWORK"] = str(fresh)
    shutil.rmtree(kernel.source)
    shutil.rmtree(kernel.build)
    facts = adapter.collect(protected={protected_id})
    assert facts == {"version": "6.6.1", "protected_ids": [protected_id],
                     "uncompiled_sources": ["drivers/absent.c", "drivers/other.c"]}
    assert set(adapter.match(facts)) == {eligible_id}
    new_id, _ = record(kernel, 4)
    assert set(adapter.match(json.loads(json.dumps(facts)))) == {eligible_id, new_id}
    adapter.reader.assert_called_once()


@pytest.mark.parametrize("tree", ["source", "build"])
def test_missing_kernel_tree_at_packaging_disables_automatic_exclusions(kernel, adapter, tree):
    shutil.rmtree(getattr(kernel, tree))
    assert adapter.assess() == []
    warning = kernel.logs[0][1] if kernel.logs else adapter.bb.warn.call_args.args[0]
    assert "leaving CVE assessments unchanged" in warning


@pytest.mark.parametrize("contents", [None, b"{", b"[]", b"{}", b"\xff"])
def test_missing_or_unreadable_kernel_cache_preserves_assessments(adapter, contents):
    if contents is not None:
        (Path(adapter.values["PKGDESTWORK"]) / "kernel-uncompiled.json").write_bytes(contents)
    assert adapter.collect() is None
    warning = adapter.bb.warn.call_args.args[0]
    assert "kernel-uncompiled.json" in warning and "leaving CVE assessments unchanged" in warning
    adapter.reader.assert_not_called()


@pytest.mark.parametrize("field,value", [
    ("version", "6.6.2"), ("version", None), ("protected_ids", "CVE-2026-1234"),
    ("protected_ids", [None]), ("protected_ids", ["invalid"]),
    ("uncompiled_sources", "drivers/absent.c"), ("uncompiled_sources", [None]),
    ("uncompiled_sources", ["drivers/absent.c", "../bad.c"]),
    ("uncompiled_sources", ["/absolute.c"]), ("uncompiled_sources", ["header.h"]),
])
def test_invalid_kernel_cache_rejected_as_a_whole(tmp_path, field, value):
    path = tmp_path / "kernel-uncompiled.json"
    facts = {"version": "6.6.1", "protected_ids": [], "uncompiled_sources": ["drivers/absent.c"]}
    facts[field] = value
    path.write_text(json.dumps(facts))
    with pytest.raises(ValueError):
        read_kernel_cve_facts(path, "6.6.1")


def test_enabling_driver_removes_it_from_uncompiled_sources(kernel):
    driver = "drivers/absent.c"
    compiled = {str(kernel.source / "drivers/present.c")}
    assert driver in uncompiled_c_files(compiled, kernel.mapper)
    compiled.add(str(kernel.source / driver))
    assert driver not in uncompiled_c_files(compiled, kernel.mapper)


@pytest.mark.parametrize("setting,value,config,diagnostic", [
    ("INHIBIT_PACKAGE_DEBUG_SPLIT", "1", "CONFIG_DEBUG_INFO=y\n", "INHIBIT_PACKAGE_DEBUG_SPLIT"),
    ("PACKAGE_DEBUG_SPLIT_STYLE", "debug-without-src", "CONFIG_DEBUG_INFO=y\n", "debug-with-srcpkg"),
    (None, None, "# CONFIG_DEBUG_INFO is not set\n", "enable CONFIG_DEBUG_INFO"),
    (None, None, "CONFIG_DEBUG_INFO=y\nCONFIG_DEBUG_INFO_SPLIT=y\n", "disable CONFIG_DEBUG_INFO_SPLIT"),
    (None, None, None, "cannot read kernel configuration"),
])
def test_bad_prerequisites_warn_and_preserve_assessments(kernel, adapter, setting, value, config, diagnostic):
    if setting:
        adapter.values[setting] = value
    config_path = kernel.build / ".config"
    if config is None:
        config_path.unlink()
    else:
        config_path.write_text(config)
    record(kernel)
    assert adapter.assess() == []
    assert diagnostic in adapter.bb.warn.call_args.args[0]
    assert "leaving CVE assessments unchanged" in adapter.bb.warn.call_args.args[0]
    adapter.reader.assert_not_called()


@pytest.mark.parametrize("source_info,diagnostic", [
    ({"lib/modules/6.6/kernel/a.ko": ["linux-test-6.6.1/drivers/present.c"]}, "packaged vmlinux"),
    ({"boot/vmlinux-6.6.1": [],
      "lib/modules/6.6/kernel/a.ko": ["linux-test-6.6.1/drivers/present.c"]}, "packaged vmlinux"),
    ({"boot/vmlinux-6.6.1": ["linux-test-6.6.1/drivers/present.c"],
      "lib/modules/6.6/kernel/a.ko": []}, "no debug sources for module"),
])
def test_detectable_partial_debug_data_prevents_exclusions(kernel, adapter, source_info, diagnostic):
    record(kernel)
    adapter.reader.return_value = source_info
    assert adapter.assess() == []
    assert diagnostic in adapter.bb.warn.call_args.args[0]


def test_empty_packaging_data_warns_once_and_leaves_assessments_unchanged(kernel, adapter):
    record(kernel)
    adapter.reader.return_value = None
    assert adapter.assess() == []
    assert len(kernel.logs) == 1
    assert kernel.logs[0][0] == "warn"
    assert "no compiled-source debug information" in kernel.logs[0][1]


def test_nul_separator_entries_do_not_disable_filtering(kernel, adapter):
    record(kernel)
    adapter.reader.return_value = {
        "boot/vmlinux-6.6.1": ["linux-test-6.6.1/drivers/present.c", ""],
        "lib/modules/6.6/kernel/a.ko": ["linux-test-6.6.1/drivers/present.c", ""],
    }
    assert len(adapter.assess()) == 1
    adapter.bb.warn.assert_not_called()
    assert kernel.logs == []


@pytest.mark.parametrize("binary", ["boot/vmlinux-6.6.1", "lib/modules/6.6/kernel/a.ko"])
def test_separator_alone_is_not_debug_source_evidence(kernel, adapter, binary):
    record(kernel)
    adapter.reader.return_value[binary] = [""]
    assert adapter.assess() == []
    assert "no debug sources" in adapter.bb.warn.call_args.args[0]


def test_missing_matcher_dependency_has_actionable_error(kernel, adapter):
    adapter.script.write_text("raise ModuleNotFoundError('No module named packaging')\n")
    with pytest.raises(RuntimeError, match="including Python packaging"):
        adapter.assess()


def test_invalid_prefix_map_warns_and_does_not_exclude(kernel, adapter):
    record(kernel)
    adapter.values["DEBUG_PREFIX_MAP"] = '"unterminated'
    assert adapter.assess() == []
    assert "leaving CVE assessments unchanged" in adapter.bb.warn.call_args.args[0]


def test_known_sysroot_header_does_not_disable_kernel_exclusions(kernel, adapter, tmp_path):
    sysroot = tmp_path / 'recipe-sysroot-native'
    header = sysroot / 'usr/lib/gcc/include/arm_neon.h'
    header.parent.mkdir(parents=True)
    header.touch()
    adapter.values['RECIPE_SYSROOT_NATIVE'] = str(sysroot)
    adapter.reader.return_value['boot/vmlinux-6.6.1'].append('/usr/lib/gcc/include/arm_neon.h')
    cve_id, _ = record(kernel)
    assert adapter.assess() == [cve_id]
    assert kernel.logs == []


@pytest.mark.parametrize('filename', ['missing.h', 'external.c'])
def test_missing_header_or_external_c_source_still_disables_exclusions(kernel, adapter, tmp_path, filename):
    sysroot = tmp_path / 'recipe-sysroot-native'
    (sysroot / 'usr/include').mkdir(parents=True)
    (sysroot / 'usr/include/external.c').touch()
    adapter.values['RECIPE_SYSROOT_NATIVE'] = str(sysroot)
    adapter.reader.return_value['boot/vmlinux-6.6.1'].append('/usr/include/' + filename)
    record(kernel)
    assert adapter.assess() == []
    assert 'unmapped or ambiguous debug source' in kernel.logs[0][1]


def test_ambiguous_sysroot_headers_still_disable_exclusions(kernel, adapter, tmp_path):
    for variable in ('RECIPE_SYSROOT', 'RECIPE_SYSROOT_NATIVE'):
        sysroot = tmp_path / variable
        header = sysroot / 'usr/include/external.h'
        header.parent.mkdir(parents=True)
        header.touch()
        adapter.values[variable] = str(sysroot)
    adapter.reader.return_value['boot/vmlinux-6.6.1'].append('/usr/include/external.h')
    record(kernel)
    assert adapter.assess() == []
    assert 'unmapped or ambiguous debug source' in kernel.logs[0][1]


def test_sysroot_header_alias_preserves_compiled_physical_file(kernel, tmp_path):
    sysroot = tmp_path / 'recipe-sysroot-native'
    header = sysroot / 'usr/include/external.h'
    header.parent.mkdir(parents=True)
    header.symlink_to(kernel.source / 'drivers/absent.c')
    kernel.mapper = SourcePaths([str(kernel.source), str(kernel.build)],
                              'linux-test-6.6.1', '/usr/src/kernel',
                              external_header_roots=[str(sysroot)])
    record(kernel)
    kernel.compiled = {'/usr/include/external.h'}
    assert exclusions(kernel) == {}


def test_real_oe_core_version_matching(kernel):
    corebase = os.environ.get("COREBASE")
    if not corebase:
        pytest.skip("Set COREBASE to test the installed OE-Core version matcher")
    pytest.importorskip("packaging.version")
    path = Path(corebase) / "scripts/contrib/improve_kernel_cve_report.py"
    spec = importlib.util.spec_from_file_location("improve_kernel_cve_report", path)
    kernel.matcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kernel.matcher)
    record(kernel)
    assert len(exclusions(kernel, version="6.6.1+git123")) == 1
    assert exclusions(kernel, version="6.6.10") == {}
    assert exclusions(kernel, version="6.5.0") == {}
    cve_id, data = record(kernel)
    del data["containers"]["cna"]["cpeApplicability"]
    save(kernel, cve_id, data)
    assert exclusions(kernel) == {}

    # A broad synthetic range used by the real-build fixture must also match
    # newer kernels through OE's matcher (whose internal sentinel is 5000).
    cve_id, data = record(kernel)
    match = data["containers"]["cna"]["cpeApplicability"][0]["nodes"][0]["cpeMatch"][0]
    match["versionEndExcluding"] = "99.0.0"
    save(kernel, cve_id, data)
    assert len(exclusions(kernel, version="7.2.8")) == 1
