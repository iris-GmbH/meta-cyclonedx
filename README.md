# meta-cyclonedx

> **:warning: Before proceeding to read the documentation, please verify that
> you are on the correct branch for your Yocto release, as the feature set and
> default configurations may vary!**

`meta-cyclonedx` is a [Yocto](https://www.yoctoproject.org/) meta-layer which
produces [CycloneDX](https://cyclonedx.org/) Software Bill of Materials
(aka [SBOMs](https://www.ntia.gov/SBOM)) from your target root filesystem.

## Features

This layer generates **CycloneDX** compliant SBOMs with the following features:

- Currently, support for CycloneDX specification 1.6 and 1.7
- Support for multiple supported Yocto (LTS) releases.
- Improved package matching against the [NIST NVD](https://nvd.nist.gov/) by
  fixing [CPE](https://nvd.nist.gov/products/cpe) generation process.
- Included [purl](https://github.com/package-url/purl-spec) package URLs.
- Added generation of an additional CycloneDX VEX file which contains
  information on patched and ignored CVEs from within the OpenEmbedded build
  system.
- Component scopes to differentiate between runtime (`required`) and build-time
  (`optional`) dependencies, enabling per-use-case SBOM filtering.
- Include component licenses.
- Added option to reduce the SBOM size by limiting SBOM collection to run-time
  packages ([which might potentially come at some expense](#potentially-missing-packages-after-runtime-filtering))

This repository was originally forked from the
[BG Networks repository](https://github.com/bgnetworks/meta-dependencytrack).

## Installation

To install this meta-layer simply clone the repository into the `sources`
directory, check out the corresponding branch for your Yocto release
(e.g. scarthgap, kirkstone, ...)
and add it to your `build/conf/bblayers.conf` file:

```sh
cd sources
git clone https://github.com/iris-GmbH/meta-cyclonedx.git
cd meta-cyclonedx
git checkout <YOCTO_RELEASE>
```

and in your `bblayers.conf` file:

```sh
BBLAYERS += "${BSPDIR}/sources/meta-cyclonedx"
```

## Configuration

> **:warning: Breaking change when upgrading to Wrynose or later:**
> Starting with Wrynose the `CYCLONEDX_INCLUDE_UNPATCHED_VULNS` option requires
> the `sbom-cve-check` class, see [sbom-cve-check Results](#sbom-cve-check-results).

To enable and configure the layer simply inherit the `cyclonedx-export` class
in your `local.conf` file:

```sh
INHERIT += "cyclonedx-export"
```

### CycloneDX Specification Version

By default, meta-cyclonedx generates **CycloneDX 1.6** format SBOMs. You can configure a different version if needed:

```sh
CYCLONEDX_SPEC_VERSION = "1.6"  # Default - modern format
# Or for newer features:
# CYCLONEDX_SPEC_VERSION = "1.7"
```

**Version differences:**

- **1.6**: Modern format with enhanced metadata and timestamps (default)
- **1.7**: Latest version with advanced cryptography transparency (CBOM), intellectual property visibility, citations, and improved custom license handling

> **Note**: CycloneDX 1.4 was accepted on this branch before the renderer
> seam backport and is not accepted anymore. If 1.4 output is mandatory, pin
> this layer to the pre-backport commit
> `7dae3e1a44e9f6355fd9985a37bfd3d711d9938b`.

### Image Component Version

The generated SBOM includes a top-level image component in metadata. Its version
value is controlled by CYCLONEDX_IMAGE_VERSION.

By default, this is derived from Yocto's distro/image version variables:

```sh
CYCLONEDX_IMAGE_VERSION = "${DISTRO_VERSION}${IMAGE_VERSION_SUFFIX}"
```

You can override it to match your release process (for example, a semantic
version, CI build number, or git tag):

```sh
CYCLONEDX_IMAGE_VERSION = "2026.07.0"
```

### Image Component Name

The name of the top-level image component in metadata is `${IMAGE_BASENAME}` by default.
You can change the name if necessary:

```sh
CYCLONEDX_IMAGE_NAME = "Fancy Image"
```

### Image Component Type

The type of the top-level image component in metadata is `firmware` by default.
You can change this type to match the type of your image if needed:

```sh
CYCLONEDX_IMAGE_TYPE = "operating-system"
```

## Recipe Component Type

The type of `components[].type` is `library` by default.
You can override the component type for all components generated from a recipe by setting the following variable in the recipe:

```sh
CYCLONEDX_COMPONENT_TYPE = "application"
```

Possible values for image and components types depend on the configured CycloneDX specification version.
For a complete list see [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/#metadata_tools_oneOf_i0_components_items_type),
[CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/#metadata_tools_oneOf_i0_components_items_type).

### Image Component CPE and PURL

By default, a CPE and PURL are not included in the top-level image component in
metadata. This can be enabled by setting:

```sh
CYCLONEDX_IMAGE_ADD_CPE_AND_PURL = "1"
```

The part of the CPE is automatically set depending on the type of the image
component (`CYCLONEDX_IMAGE_TYPE`). The CPE part will be set to `o` for the
`firmware` and `operating-system` type, `a` for `application`, `h` for `device`
and `*` for any other type.

The vendor used in the CPE can be set with:

```sh
CYCLONEDX_IMAGE_VENDOR = "vendor"
```

The product and version of the CPE are the same as the name and version of the
image component (see `CYCLONEDX_IMAGE_NAME` and `CYCLONEDX_IMAGE_VERSION`).
Characters that are reserved in CPE 2.3 are escaped in the generated values.

You may also completely replace the default generated CPE 2.3 by setting:

```sh
CYCLONEDX_IMAGE_CPE = "cpe:2.3:o:linux:linux_kernel:6.18.56:*:*:*:*:*:*:*"
```

This value is validated against the CPE 2.3 specification.

The PURL for the image will be generated with the `BPN` and `PV` of the image
recipe and will also include the layername if available.
Additionally, the layer revision and remote url will be included as qualifiers
if they can be resolved for the layer.
Credentials embedded in the resolved remote url are stripped.
See the [Yocto Definition in the PURL Specification](https://github.com/package-url/purl-spec/blob/ebbeb6fd2f391cd786e6ce075c9cb78ef3ca4bf5/types/yocto-definition.json#L46)
for reference.

### Yocto Metadata Layer References

The layers that have a git remote url are added to the `externalReferences` of
the top-level image component in metadata by default. The `url` of the external
reference is in the format `{remote_url}@{revision}`; a remote configured as
scp-style git shorthand (`user@host:path`) becomes the equivalent
`ssh://user@host/path` `{remote_url}`, so the reference passes schema
validation.
Layers for which no git remote url can be resolved are skipped with a warning.
Credentials embedded in a resolved remote url are stripped from the reference
and its properties. Layer references use the CycloneDX `vcs` external reference
type.
If the layer has been modified, `with uncommitted changes` will be appended to
the comment of the external reference.

For CycloneDX SBOMs with version 1.7 the name, remote url, revision and whether
it was modified are saved as `properties`. The property names for these are
`yocto:layer:name`, `yocto:layer:remote_url`, `yocto:layer:rev` and
`yocto:layer:is_modified` respectively.

You may disable this by setting:

```sh
CYCLONEDX_ADD_LAYER_REFERENCES = "0"
```

### CPE Update

`CYCLONEDX_CPE_UPDATE` controls the CPE update field. It defaults to `-` (not
applicable), unlike `*` (any update), to avoid overly broad vulnerability matches.

Override it per recipe for specific updates, such as release candidates:

```bitbake
CYCLONEDX_CPE_UPDATE = "rc3"
```

### Runtime vs Build-time Packages

By default, meta-cyclonedx will only include run-time packages in the SBOM,
which drastically reduces the number of potentially irrelevant packages.
However, this can lead to valid packages being omitted from the SBOM
(see [here](#potentially-missing-packages-after-runtime-filtering)).

If preferred, you can add the following configuration setting
(e.g in your local.conf), which will cause meta-cyclonedx to include
all build-time packages as well:

```sh
CYCLONEDX_RUNTIME_PACKAGES_ONLY = "0"
```

### Extra Runtime Recipes

Some components are embedded directly into the image without going through the
normal package installation process (e.g. OP-TEE compiled into a fitImage).
Because these recipes do not produce rootfs packages, they are not detected by
the standard runtime package discovery and would either be omitted (when
`CYCLONEDX_RUNTIME_PACKAGES_ONLY = "1"`) or included only as build-time
components with `scope = "optional"`/`"excluded"`.

Use `CYCLONEDX_EXTRA_RUNTIME_RECIPES` to explicitly list such recipes so that
they are always included in the SBOM with `scope = "required"`:

```sh
CYCLONEDX_EXTRA_RUNTIME_RECIPES = "optee-os trusted-firmware-a"
```

Multiple recipe names are separated by spaces. Each listed recipe must have
already run `do_populate_cyclonedx` during the build, otherwise an error is
raised and the recipe is skipped.

### Recipe-contributed CycloneDX Fragments

Language ecosystems that resolve their own dependency trees — cargo, npm, go —
are invisible to OpenEmbedded's package model. The image BOM lists the recipe
that builds the binary, but not the modules linked into it, so for instance a
Rust service appears as a single component while the crates it depends on
(and their advisories) are missing.

A recipe can close that gap by generating a CycloneDX document at build time and
pointing `CYCLONEDX_EXTRA_BOM_FILES` at it:

```sh
CYCLONEDX_EXTRA_BOM_FILES = "${B}/cargo-cyclonedx.json"
```

Multiple documents are separated by spaces. Each file is read during
`do_populate_cyclonedx`, so it must already exist by then — a recipe that
generates the document while building should order the task accordingly:

```sh
addtask do_populate_cyclonedx after do_compile
```

The components and dependency edges are merged into the image BOM verbatim.
They already carry their own bom-refs, purls and dependency edges, so the CPE
deduplication and the recipe-name dependency remapping applied to Yocto-derived
components are deliberately skipped — those would corrupt an externally
resolved tree. Duplicate `bom-ref`s (the same crate pulled in by two recipes)
are dropped, keeping the first occurrence.

The document's own root — `metadata.component`, the module the recipe builds —
is carried over as a component too, and a dependency edge is added from the
contributing recipe's component to it. The resulting tree therefore hangs off
the package it belongs to:

```
ripgrep (pkg:yocto)          the recipe, as discovered by Yocto
└── ripgrep (metadata.component of the contributed document)
    └── regex (pkg:cargo) → aho-corasick (pkg:cargo) → …
```

Both steps are needed: CycloneDX does not repeat `metadata.component` inside
`components`, yet the document's dependency edges reference it, so without
them the merged tree would hang off an unresolvable bom-ref and the modules
would float unattributed at the top level of the BOM.

By default, a missing or unparsable file will cause the build to fail.
You may change this behavior to emit only a warning instead
by setting:

```sh
CYCLONEDX_EXTRA_BOM_FILES_FAIL_ON_BROKEN_BOM_FILES = "0"
```

### Extra Runtime Image Recipes

Some images embed another complete image inside them — the most common case is a
initramfs that is bundled into a fitImage. The embedded image has its own rootfs
and its own components, and those components belong in the outer image's SBOM.

Because the embedded image is built separately, its SBOM is generated and
deployed independently. Use `CYCLONEDX_EXTRA_RUNTIME_IMAGE_RECIPES` to name the
image recipes whose completed SBOMs should be merged into the current image's
SBOM+VEX:

```sh
CYCLONEDX_EXTRA_RUNTIME_IMAGE_RECIPES = "dm-verity-image-initramfs"
```

Multiple image names are separated by spaces.

**Merging behaviour:**

- **Deduplication by CPE.** A component that exists in both SBOMs is kept
  exactly once (the parent's copy wins). Dependency edges from both images
  are preserved under the parent's `bom-ref`, so the dependency graph
  remains complete. The surviving copy keeps the more significant of the two
  scopes, ordered `required` > `optional` > `excluded`.
- **Unique components** from the included image are added to the parent SBOM
  with `scope = "required"`, unless they already declare a scope of their own.
- **The included image itself** appears as an additional `firmware` component
  with `scope = "required"` in the parent SBOM and is listed as a direct
  dependency of the parent image in the root `dependsOn` entry.
- **VEX vulnerabilities** are merged: the included image's SBOM serial is
  remapped to the parent's, shared `bom-ref`s are remapped, and CVE IDs are
  deduplicated — additional `affects` entries are appended to existing
  vulnerability records rather than creating duplicates.

All scope handling above is skipped when `CYCLONEDX_ADD_COMPONENT_SCOPES` is
disabled.

**Task ordering** is handled automatically. BitBake injects a
`do_cyclonedx_complete` dependency for each listed image into the parent's
`do_rootfs`. This waits for the included image's CycloneDX deployment and,
when that image inherits `sbom-cve-check`, its final CVE-enriched VEX.

The documents are read from an internal, sstate-managed image-data store,
not by reconstructing the included image's public filenames. Each image
publishes its own documents and a manifest selecting the VEX to consume.
The store is separated by multiconfig, package architecture and recipe.
It is restored with the corresponding deployment tasks, so lookup also
works when those tasks are restored from sstate.

Public SBOM/VEX filenames and links retain the usual image naming convention.
By default, image recipes publish these links:

```
${CYCLONEDX_EXPORT_DIR}/${IMAGE_LINK_NAME}.cyclonedx.bom.json
${CYCLONEDX_EXPORT_DIR}/${IMAGE_LINK_NAME}.cyclonedx.vex.json
```

The link paths can be customized with `CYCLONEDX_EXPORT_SBOM_LINK` and
`CYCLONEDX_EXPORT_VEX_LINK`, or disabled by setting them to an empty string.
Neither affects cross-image lookup. The included image can use a different
`IMAGE_BASENAME`, `IMAGE_NAME_SUFFIX`, timestamp or export directory.
If its internal image data is missing, a warning is emitted and the image
is skipped without failing the export.

### Component Scopes

When including both runtime and build-time packages, meta-cyclonedx uses
[CycloneDX component scopes](https://cyclonedx.org/docs/1.6/json/#components_items_scope)
to differentiate between them:

- Runtime packages are marked with `"scope": "required"`
- Build-time only packages are marked with `"scope": "optional"`

This allows tools to filter components based on their use case:

- **CVE matching**: Focus on components with `"scope": "required"`
- **License compliance**: Include all components regardless of scope
- **Supply chain tracking**: Include all components regardless of scope

Component scopes are enabled by default and available in both CycloneDX 1.6 and 1.7
specifications. If you need to disable them (e.g., for compatibility with certain
SBOM profiles or tools):

```sh
CYCLONEDX_ADD_COMPONENT_SCOPES = "0"
```

### Vulnerability Analysis Timestamps

By default, vulnerability analysis records include `firstIssued` and `lastUpdated`
timestamps when using CycloneDX 1.6. To generate minimal VEX documents without timestamps:

```sh
CYCLONEDX_ADD_VULN_TIMESTAMPS = "0"
```

### Kernel CVE Filtering

This option compares the affected C source files named in a kernel CVE record
with the source-file list extracted from the kernel and modules' DWARF debug
information. When the CVE matches your kernel version and none of its affected
files appear in that list, it adds a VEX assessment of `not_affected` with the
justification `code_not_present`.

This can reduce Dependency-Track findings for code excluded by your kernel
configuration. The SBOM remains unchanged, and explicit `CVE_STATUS` decisions
take precedence.

**Header file limitation:** If a CVE lists a header (`.h`) as affected,
the filter leaves the CVE unchanged, even for a disabled driver. DWARF can
omit a header even when the kernel uses it.

Enable it in your distro configuration or `local.conf`:

```bitbake
CYCLONEDX_VEX_ADD_KERNEL_CVE = "1"  # Default: "0"
```

> [!CAUTION]
> A file missing from the DWARF source list is treated as evidence that its code
> was not built. The check does not determine whether a vulnerability can be
> exploited. If a CVE record omits an affected file, or debug information omits a
> compiled file, vulnerable code can still be present despite a `not_affected`
> result. **Leave it disabled if that risk is unacceptable.**

Enabling the filter automatically fetches the CVE List database, which requires
several GB of disk space. The filter applies only to the kernel recipe (`virtual/kernel`).

Missing or ambiguous source information leaves CVE assessments unchanged.

**Kernel configuration:**

- Kernel debug information enabled (`CONFIG_DEBUG_INFO=y`, e.g. select DWARF4).
- Split debug information disabled (`CONFIG_DEBUG_INFO_SPLIT=n`).

**Yocto build settings:**

Enable source-aware debug packaging in the kernel `.bbappend`:

```bitbake
INHIBIT_PACKAGE_DEBUG_SPLIT = "0"
PACKAGE_DEBUG_SPLIT_STYLE = "debug-with-srcpkg"
```

Keep the original kernel source and build trees in the build workspace for VEX
refreshes. If you use `rm_work`, add the kernel recipe to `RM_WORK_EXCLUDE` in
your distro configuration or `local.conf`, for example `RM_WORK_EXCLUDE += "linux-yocto"`.
An image restored from sstate alone does not provide these trees. Missing or
changed trees produce a warning and skip automatic kernel exclusions.

The kernel recipe records the compiled source paths and a fingerprint of the
source files and configuration used for matching.
The CVE database is read after `do_rootfs`, when the image's checked VEX is
written (see [sbom-cve-check Results](#sbom-cve-check-results)). Database updates
can refresh those exclusions without rebuilding the kernel's CycloneDX data
or the root filesystem. `CYCLONEDX_EXPORT_VEX_LINK` points at the checked VEX,
which includes the automatic kernel exclusions.

### sbom-cve-check Results

Since Wrynose, OE-core checks the image SPDX SBOM for CVEs with the
`sbom-cve-check` class. For images inheriting it, meta-cyclonedx adds its
results to the VEX, so the analysis done at build time (fixed versions, stable
kernel backports, sources not compiled, `CVE_STATUS`, ...) reaches
DependencyTrack instead of showing up there as open findings. It is enabled
with the OE-core fragment:

```sh
bitbake-config-build enable-fragment core/yocto/sbom-cve-check
```

The fragment fetches the NVD and CVE List databases, several GB each, and
updates them on every build unless their revisions are pinned.

The results of each recipe are added to its components, matched by CPE, as
follows. Statements the VEX already has for a CVE and component are kept.

| CVE status / keyword                                                                                   | VEX state                                                                                                                       | `analysis.justification` by default                                                             |
| ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `Ignored` / `not-applicable-config`                                                                    | `not_affected`                                                                                                                  | `requires_configuration`                                                                        |
| `Ignored` / `not-applicable-platform`                                                                  | `not_affected`                                                                                                                  | `requires_environment`                                                                          |
| `Ignored` / `ignored`, `cpe-incorrect`, `disputed`, `upstream-wontfix`                                 | `not_affected`                                                                                                                  | omitted                                                                                         |
| `Ignored` / custom or unspecified keyword                                                              | `not_affected`                                                                                                                  | omitted                                                                                         |
| `Patched` / `version-not-in-range`                                                                     | `not_affected`                                                                                                                  | `code_not_present`                                                                              |
| `Patched` / `patched`, `backported-patch`, `cpe-stable-backport`, `fixed-version`, `fix-file-included` | `resolved`                                                                                                                      | omitted                                                                                         |
| `Unpatched` / `unpatched`, `vulnerable-investigating`, `version-in-range`                              | report merge only, with `CYCLONEDX_INCLUDE_UNPATCHED_VULNS = "1"`; uses `CYCLONEDX_UNPATCHED_VULNS_STATE` (default `in_triage`) | status-specific mapping, if any, when the configured state is `not_affected`; otherwise omitted |
| `Unknown` / `unknown`                                                                                  | not exported                                                                                                                    | omitted                                                                                         |

Recipe `CVE_STATUS` statements and merged report issues use the same
status-specific justification mappings. A keyword that states no reason of its
own leaves the justification unspecified, so the field is omitted, not emitted
as an empty string or `null`: a bare `ignored` covers disputed advisories,
wrong CPEs and accepted risk alike, and none of them shows that the vulnerable
code is absent from the binary. DependencyTrack computes suppression from the
state alone, so the omission costs nothing there. The existing VEX state and
any supplied free-text reason in `analysis.detail` are preserved. See
[ADR-0016](docs/adr/0016-justify-not-affected-vex-statements.md) for the
decision.

The kernel compiled-source filter separately uses `code_not_present` when
the affected files were not compiled.

The merged VEX is written after `do_sbom_cve_check` to
`CYCLONEDX_EXPORT_SBOM_CVE_CHECK_VEX` (default
`${IMAGE_NAME}.cyclonedx.sbom-cve-check.vex.json`), and
`CYCLONEDX_EXPORT_VEX_LINK` points at it. The same checked VEX is written,
without the sbom-cve-check results, when only kernel CVE filtering is enabled. The report is read through the
`${IMAGE_LINK_NAME}` link, and `SBOM_CVE_CHECK_EXPORT_CVECHECK` must stay in
`SBOM_CVE_CHECK_EXPORT_VARS` (the default).

With `SBOM_CVE_CHECK_EXPORT_SPDX3` in `SBOM_CVE_CHECK_EXPORT_VARS` (the
default), every statement of a CVE also gets all CVSS metrics of the SPDX3
report as `ratings`: each CVSS version and source (NVD and the CNAs) with its
score, severity and vector. The Yocto report has only one score per CVSS
version and one vector.

### Component Licenses

By default, component licenses are included in the SBOM.

You may choose to exclude license information from your SBOM:

```sh
CYCLONEDX_ADD_COMPONENT_LICENSES = "0"
```

The licenses data is taken from the component recipe
(see [LICENSE](https://docs.yoctoproject.org/singleindex.html#term-LICENSE).
Single licenses are matched against a list of [known SPDX licenses](/https://github.com/iris-GmbH/meta-cyclonedx/tree/main/meta/files/spdx-license-list-data)
where possible.

If multiple licenses are specified using `&` or `|`, the license is converted
into a [SPDX license expression](https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/#).

Additionally, simple expressions (only containing "AND" operators) are split
into multiple license entries by default, improving the SBOM data quality.
Note however, that this might not be supported by your SBOM consuming tool of
choice (e.g. [DependencyTrack](https://github.com/DependencyTrack/dependency-track/issues/170)).

To disable this feature you can set

```sh
CYCLONEDX_SPLIT_LICENSE_EXPRESSIONS = "0"
```

### Component Source and Build Input References

By default, `externalReferences` using `SRC_URI` aren't added to components.
This can be enabled by setting:

```sh
CYCLONEDX_ADD_COMPONENT_SOURCE_REFERENCES = "1"
```

The generated references describe both component source locations and direct
local build inputs. Version-control fetchers use the CycloneDX `vcs` external
reference type; other remote fetchers use `distribution`.

For remote sources, the `url` of the external reference is the URL from
`SRC_URI`. If a revision is set for that source, `@{revision}` will be added to
the external reference's `url` as well. Hashes set for a remote source are
included in the `hashes` property.

A `SRC_URI` entry that embeds credentials, e.g.
`https://user:token@git.internal/repo.git`, is published without them: the
reference `url` and the `yocto:src_uri` property use the credential-free URL,
which stays usable with the consumer's own credentials. The build log notes
the stripping and masks the credentials.

Direct `file://` entries that resolve inside a configured Yocto metadata layer
are included as `other` references. Their URL has the form
`file:{layer}/{layer-relative-path}`, and regular files include a computed
SHA-512 hash. The reference comment identifies the owning layer. Entries that
cannot be resolved or attributed to a configured layer are skipped with a
warning.
Absolute local paths are normalized to the layer-relative URL so build-host
paths are not exposed.

Local VCS repositories are not added because they do not provide portable
component source locations. Fetchers whose effective transport is `file`, such
as `git://` or `gitsm://` with `protocol=file` or without a hostname, are
skipped with a warning. References are collected without network access;
sources whose revision can only be resolved by contacting the network (e.g.
`AUTOREV`) are skipped with a warning. Every warning identifies the affected
`SRC_URI` entry, with credentials masked.

For CycloneDX SBOMs with version 1.7, the URL, revision and options of a source
are added as properties named `yocto:src_uri`, `yocto:srcrev` and
`yocto:src_uri:{option}` respectively. Local file references also include
`yocto:layer:name` and `yocto:layer:path`. When present, the corresponding
top-level Yocto metadata layer reference supplies its remote URL, revision and
modification state.

### Component Properties

The CycloneDX spec supports a `properties` array on components for arbitrary
organization-specific metadata (e.g. downstream/vendor tagging). You can
populate it per-recipe with a space-separated list of `name=value` pairs:

```sh
CYCLONEDX_COMPONENT_PROPERTIES = "custom:modified=true custom:team=platform"
```

Entries missing an `=` are skipped with a warning rather than failing the
build. The variable is empty (no properties added) by default.

### CycloneDX 1.7 Optional Features

When using CycloneDX 1.7, you can enable additional optional features for enhanced SBOM quality:

#### License Expression Details

For custom or proprietary licenses (appearing as `LicenseRef-*` in expressions), you can include the actual license text in the SBOM:

```sh
CYCLONEDX_ADD_LICENSE_DETAILS = "1"  # default: enabled for 1.7
```

This feature extracts license text from:

- Yocto's `COMMON_LICENSE_DIR` (e.g., `/meta/files/common-licenses/`)
- Package-specific license files referenced in `LIC_FILES_CHKSUM`

The license text is embedded in the SBOM's `expressionDetails` field, enabling SBOM consumers to view the full license content without external lookups.

#### Citations

Citations document the SBOM's provenance and generation methodology:

```sh
CYCLONEDX_ADD_CITATION = "1"  # default: enabled for 1.7
```

This adds a root-level `citations` array attributing the document to the yocto
tooling recorded in `metadata.tools`, enabling supply chain transparency.

#### Traffic Light Protocol (TLP) Marking

For enterprise environments, you can mark SBOMs with TLP distribution restrictions:

```sh
CYCLONEDX_TLP_MARKING = "GREEN"  # options: CLEAR, GREEN, AMBER, AMBER_AND_STRICT, RED
```

TLP markings control how the SBOM can be shared:

- `CLEAR`: Unlimited distribution
- `GREEN`: Community-wide distribution
- `AMBER`: Limited distribution to organizations
- `AMBER_AND_STRICT`: Limited distribution to specified recipients only
- `RED`: Personal for named recipients only

Leave empty (default) to omit TLP marking.

#### Unsupported Advanced Features

The following CycloneDX 1.7 features are **not currently supported** due to the high implementation complexity and lack of native Yocto support:

**Cryptography Bill of Materials (CBOM)**

- Documents cryptographic algorithms, certificates, keys, and protocols
- Use case: Post-quantum cryptography (PQC) readiness and compliance
- Why unsupported: Requires binary analysis tools to detect crypto usage in compiled packages. Yocto does not natively track cryptographic algorithms used by components.
- Manual workaround: Use the `properties` field to add custom crypto metadata if needed

**Patent Assertions**

- Documents patent ownership, licensing, and defensive termination clauses
- Use case: IP due diligence, M&A activities, patent litigation defense
- Why unsupported: Requires manual legal research and patent database maintenance per package. Open source recipes do not include patent information.
- Manual workaround: Use the `properties` field or external SBOM enrichment tools

If you have specific requirements for these features, consider using external SBOM enrichment tools after generation or contributing implementations that integrate with specialized crypto scanners.

### Minimal SBOM Configuration

Meta-cyclonedx supports generating a **minimal SBOM** that includes only the essential information required by the CycloneDX specification. This is useful for:

- Reducing SBOM file size
- Compliance with minimal SBOM requirements
- Fast SBOM generation
- Environments with strict data minimization policies

#### What's Included in a Minimal SBOM

The minimal SBOM always contains:

**Component Information:**

- `name` - Component name
- `version` - Component version
- `type` - Component type (typically "library")
- `bom-ref` - Unique reference identifier

**Identifiers:**

- `cpe` - Common Platform Enumeration for vulnerability matching
- `purl` - Package URL for package identification

**Relationships:**

- `dependencies` - Component dependency graph

**Metadata:**

- `bomFormat`, `specVersion`, `serialNumber`, `version`
- `timestamp` - SBOM generation time
- `tools` - SBOM generation tool information

**VEX (Vulnerability Exploitability Exchange):**

- `vulnerabilities` - CVE status information (patched/ignored)

#### Minimal Configuration Example

To generate a minimal SBOM, disable all optional features:

```sh
INHERIT += "cyclonedx-export"

# Use minimal configuration
CYCLONEDX_SPEC_VERSION = "1.6"           # or "1.7"
CYCLONEDX_RUNTIME_PACKAGES_ONLY = "1"    # Runtime packages only
CYCLONEDX_ADD_COMPONENT_SCOPES = "0"     # Disable scope marking
CYCLONEDX_ADD_VULN_TIMESTAMPS = "0"      # Disable VEX timestamps
CYCLONEDX_ADD_COMPONENT_LICENSES = "0"   # Exclude licenses
```

This produces the smallest valid CycloneDX SBOM with only essential vulnerability and package information.

### Advanced Configuration Summary

```sh
# Specification version (default: "1.6")
CYCLONEDX_SPEC_VERSION = "1.6"  # or "1.7"

# Version for metadata.component in the generated SBOM
# (default: "${DISTRO_VERSION}${IMAGE_VERSION_SUFFIX}")
CYCLONEDX_IMAGE_VERSION = "${DISTRO_VERSION}${IMAGE_VERSION_SUFFIX}"

# The top-level image component type.
# Value must be a valid CycloneDX specified type (default: "firmware").
CYCLONEDX_IMAGE_TYPE = "firmware"

# Include build-time packages (default: "1" = runtime only)
CYCLONEDX_RUNTIME_PACKAGES_ONLY = "1"

# Add component scopes (default: "1")
CYCLONEDX_ADD_COMPONENT_SCOPES = "1"

# Add vulnerability timestamps in 1.6+ (default: "1")
CYCLONEDX_ADD_VULN_TIMESTAMPS = "1"

# Filter kernel CVEs against actually-compiled sources (default: "0").
CYCLONEDX_VEX_ADD_KERNEL_CVE = "0"

# Add component licenses (default: "1")
CYCLONEDX_ADD_COMPONENT_LICENSES = "1"

# split license expressions into multiple license entries
# when possible (default: "1")
CYCLONEDX_SPLIT_LICENSE_EXPRESSIONS = "1"

# Space-separated "name=value" pairs attached to this recipe's components
# as a CycloneDX properties array (default: "").
CYCLONEDX_COMPONENT_PROPERTIES = ""

# CycloneDX 1.7 optional features
CYCLONEDX_ADD_LICENSE_DETAILS = "1"  # Include license text for custom licenses
CYCLONEDX_ADD_CITATION = "1"         # Document SBOM provenance
CYCLONEDX_TLP_MARKING = ""           # TLP marking (CLEAR|GREEN|AMBER|AMBER_AND_STRICT|RED)

# Space-separated list of recipes to always include with scope "required",
# even if they do not produce rootfs packages (default: "").
CYCLONEDX_EXTRA_RUNTIME_RECIPES = ""
```

### Use with non-rootfs image recipes

The default use of `cyclonedx-export.bbclass` only produces SBOM for recipes
that inherits `image.bbclass`. In order to produce an SBOM for an image like
recipe that does not generate a filesystem image, and thus not inherits
`image.bbclass`, you can use the `CYCLONEDX_EXPORT_DEPENDS` variable to list the
dependencies to consider/include. Something like this

```sh
CYCLONEDX_EXPORT_DEPENDS = "${DEPENDS}"
```

The dependencies will be filtered so that non-target recipes are excluded, and
the remaining dependencies will be processed with `PREFERRED_PROVIDER_*`
variables, so that you can include things like `virtual/bootloader` and
`virtual/kernel`.

Note: There is no recursion of `CYCLONEDX_EXPORT_DEPENDS`, so only the listed
dependencies are included in the SBOM. So while this does allow using with any
kind of recipe, it is in-practise mainly usable for simple compound images, like
a bootloader image consisting of the output from a handful of recipes.

In addition to settting `CYCLONEDX_EXPORT_DEPENDS` you will also need to hook up
`do_populate_cyclonedx` and `do_deploy_cyclonedx` tasks. The
`do_populate_cyclonedx` task should be added to `recrdeptask` flag on the recipe
task that produces the image output, and the `do_deploy_cyclonedx` task should
be added to the recipe.

#### Example for producing SBOM for a genimage.bbclass recipe

This is an example of how to produce SBOM for an image recipe using
`genimage.bbclass` from [meta-ptx](https://github.com/pengutronix/meta-ptx):

```sh
CYCLONEDX_EXPORT_DEPENDS = "${DEPENDS}"
do_genimage[recrdeptask] += "do_populate_cyclonedx"
addtask do_deploy_cyclonedx after do_deploy before do_build
```

## Usage

Once everything is configured simply build your image as you normally would.
By default the final CycloneDX SBOM and VEX files are saved to the same folder
as the corresponding image file(s) (`${DEPLOY_DIR_IMAGE}`), using a filename suffix of
`.cyclonedx.bom.json` and `.cyclonedx.vex.json` respectively.

## Uploading to DependencyTrack (tested against DT v4.11.4)

While this layer does not offer a direct integration with DependencyTrack
(we consider that a feature, since it removes dependencies to external
infrastructure in your build),
it is perfectly possible to use the produced SBOMs within DependencyTrack.

At the time of writing DependencyTrack does not support uploading component
and vulnerability information in one go (which is why we currently create a
separate `vex.json` file). The status on supporting this may be tracked
[here](https://github.com/DependencyTrack/dependency-track/issues/919).

### Manual Upload

1. Go into an existing project in your DependencyTrack instance or create a new
   one.
2. Go to the _Components_ tab and click _Upload BOM_.
3. Select the `bom.json` file from your deploy directory.
4. Wait for the vulnerability analysis to complete.
5. Go to the _Audit Vulnerabilities_ tab and click _Apply VEX_.
6. Select the `vex.json` file from your deploy directory.

### Automated Upload

You may want to script the upload of the SBOM files to DependencyTrack,
e.g. as part of a CI job that runs after your build is complete.

This is possible by leveraging DependencyTracks REST API.

Please refer to [DependencyTracks REST API documentation](https://docs.dependencytrack.org/integrations/rest-api/)
regarding the usage of these endpoints as well as the required token
permissions.

An example python script can be found at
`examples/automated-dependencytrack-upload.py` and may be freely used (CC0-1.0).

## Contributing

Thanks for your interest in contributing to `meta-cyclonedx`!

Please read the dedicated [./CONTRIBUTING.md](CONTRIBUTING.md) file before
opening issues or pull requests.

### Development

SBOM and VEX document semantics live in the layer's `lib/meta_cyclonedx.py`
renderer module, which consumes normalized build and artifact facts; the
`cyclonedx-export` class is a BitBake adapter that collects those facts and
deploys the documents. The renderer is importable without a Yocto build and
is covered by a behavioral test suite:

```sh
python3 -m pytest tests/
```

Maintainers can run the kas acceptance matrix with `pytest -m integration`;
prerequisites and the deployed-artifact checks are described in
[docs/testing.md](docs/testing.md).

## Known Limitations

### Potentially Missing Packages After Run-time Filtering

We use the `image_list_installed_packages` function from upstream
OpenEmbedded as a means to reduce the SBOM contents to packages that are added
to the final resulting rootfs. This drastically reduces the "noise" generated
by CVEs in build-time dependencies. This however comes with some potential
downsides (i.e. Missing some packages), as discussed
[here](https://github.com/savoirfairelinux/meta-cyclonedx/issues/9#issue-2494183505).

### Missing Dependencies with Modern Programming Languages

OpenEmbedded and its core mechanisms work best with "traditional" programming
languages such as C and C++, as these are the languages that they were
initially designed around. For instance, a core-assumption prevalent in many
OE mechanisms (including those we depend on in meta-cyclonedx) is that each
library is described in its own OE recipe. This however does not work well
with many modern programming languages, which often come with their own package
managers (e.g. NPM, Cargo, Go Modules, ...), which OpenEmbedded does not know
about. As a result, additional dependencies pulled in by the respective
programming language's package manager will be missing from the SBOM
generated by this layer, unless additional steps are taken.

Please refer to the section [Recipe-contributed CycloneDX Fragments](#recipe-contributed-cyclonedx-fragments)
on how to include these dependencies in the SBOM generation process.

### Kernel CVE Filtering Depends on an Internal oe-core Script

`CYCLONEDX_VEX_ADD_KERNEL_CVE` relies on oe-core's internal
`scripts/contrib/improve_kernel_cve_report.py`, which is not a stable,
guaranteed API and could move or change in a future Yocto release.
