# SPDX-License-Identifier: MIT
require recipes-core/images/core-image-minimal.bb

CYCLONEDX_EXPORT_SBOM = "${DEPLOY_DIR_IMAGE}/${PN}.cyclonedx.bom.json"
CYCLONEDX_EXPORT_VEX = "${DEPLOY_DIR_IMAGE}/${PN}.cyclonedx.vex.json"
