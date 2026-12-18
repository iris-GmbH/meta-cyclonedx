# SPDX-License-Identifier: MIT
require kernel-cve-test-backend.inc

FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI += "file://kernel-cve.cfg file://kernel-cve-fixture.patch"

# Use real recipe decisions and patch detection, not a mocked VEX producer.
CVE_PRODUCT:append = " linux:cyclonedx_fixture_kernel"
CVE_STATUS[CVE-2099-0007] = "unpatched: synthetic acceptance case"
CVE_STATUS[CVE-2099-0009] = "ignored: synthetic acceptance decision"

# Capture independent packaging evidence before the trees can disappear.
PACKAGEFUNCS += "kernel_cve_test_evidence"
python kernel_cve_test_evidence() {
    import json
    import oe.package
    from pathlib import Path

    source_info = oe.package.read_debugsources_info(d) or {}
    vmlinux = [sources for binary, sources in source_info.items()
               if os.path.basename(binary).startswith('vmlinux')]
    dummy = [sources for binary, sources in source_info.items()
             if os.path.basename(binary) == 'dummy.ko']
    def mentions(source_lists, path):
        return any(src == path or src.endswith('/' + path)
                   for sources in source_lists for src in sources)
    config = Path(d.getVar('B'), '.config').read_text().splitlines()
    evidence = {
        'debug_info': 'CONFIG_DEBUG_INFO=y' in config,
        'dummy_module': 'CONFIG_DUMMY=m' in config,
        'vmlinux_records': len(vmlinux),
        'main_source_present': mentions(vmlinux, 'init/main.c'),
        'dummy_records': len(dummy),
        'dummy_source_present': mentions(dummy, 'drivers/net/dummy.c'),
        'fixture_sources_exist': all(Path(d.getVar('S'), 'drivers/cyclonedx-test', name).is_file()
                                     for name in ('absent.c', 'absent.h', 'absent.S')),
    }
    Path(d.getVar('PKGDESTWORK'), 'kernel-cve-evidence.json').write_text(json.dumps(evidence))
}

# Force a CycloneDX cache miss independently of the packaging signature.
do_populate_cyclonedx[vardeps] += "KERNEL_CVE_TEST_FRAGMENT"
python do_populate_cyclonedx:append() {
    import json
    from pathlib import Path

    evidence = json.loads(Path(d.getVar('PKGDESTWORK'), 'kernel-cve-evidence.json').read_text())
    taskdeps = d.getVar('BB_TASKDEPDATA', False) or {}
    evidence['database_in_graph'] = any(dep[0] == 'cyclonedx-cvelist-native'
                                        for dep in taskdeps.values())
    Path(d.getVar('CYCLONEDX_PNDATA_WORKDIR'), 'linux-yocto.kernel-cve-evidence.json').write_text(json.dumps(evidence))
}
do_populate_cyclonedx[vardepsexclude] += "BB_TASKDEPDATA"
