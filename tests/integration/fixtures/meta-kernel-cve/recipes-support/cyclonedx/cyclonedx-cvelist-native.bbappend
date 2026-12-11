# SPDX-License-Identifier: MIT
# Exercise the production native recipe/sysroot dependency without fetching
# the full upstream CVE database. Only this test configuration sees the append.
require kernel-cve-test-records.inc

S = "${WORKDIR}"
CYCLONEDX_KERNEL_CVE_DB_SRCREV = "${KERNEL_CVE_TEST_DB_REVISION}"
RM_WORK_EXCLUDE += "${PN}"

python do_install() {
    from pathlib import Path

    destination = Path(d.getVar('D') + d.getVar('datadir'), 'cyclonedx/cvelist')
    write_kernel_cve_test_records(d, destination)
}
