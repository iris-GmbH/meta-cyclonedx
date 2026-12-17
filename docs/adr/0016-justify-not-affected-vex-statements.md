# Justify not_affected statements only where CVE_STATUS states the reason

CycloneDX asks for an `analysis.justification` on a `not_affected` statement, and the
`CVE_STATUS` keyword that produced the statement is the only evidence available for it. A
keyword that names a justification maps to one in both renderer paths, recipe
`CVE_STATUS` statements and merged sbom-cve-check issues: `not-applicable-config` →
`requires_configuration`, `not-applicable-platform` → `requires_environment`,
`version-not-in-range` → `code_not_present`. Every other ignored keyword (`ignored`,
`cpe-incorrect`, `disputed`, `upstream-wontfix`, and custom or unspecified keywords)
records only that a maintainer dismissed the advisory, so the justification stays
unspecified and the field is omitted. The kernel compiled-source filter keeps its own
`code_not_present`, whose evidence is the compiled object list rather than a keyword.

## Consequences

- No configuration option infers `code_not_present` from a bare `ignored`, not even as an
  explicit opt-in: that keyword covers disputed advisories, wrong CPEs and accepted risk
  alike, and none of them establishes that the vulnerable code is absent from the shipped
  binary. Whoever can make that claim states it with `version-not-in-range`.
- Omitting the field costs nothing in DependencyTrack. Versions 4.9.0 to 5.2.3 compute
  suppression from the state alone (`suppress = FALSE_POSITIVE || NOT_AFFECTED ||
  RESOLVED`) and store the justification on the analysis trail only, so an unjustified
  `not_affected` statement suppresses the same findings as a justified one; this was
  reproduced against a live 5.2.3 in [PR #171](https://github.com/iris-GmbH/meta-cyclonedx/pull/171).
- The `Ignored` to `not_affected` state mapping is unchanged, and `Patched` statuses
  other than `version-not-in-range` stay `resolved`, where the schema defines no
  justification. In the report merge, an `Unpatched` statement whose configured
  `CYCLONEDX_UNPATCHED_VULNS_STATE` is `not_affected` carries a justification only when
  its keyword is mapped, which the default keywords are not.
- `analysis.detail` keeps the original status keyword and the supplied free-text reason in
  both paths, so an unspecified justification still carries the human explanation. Do not
  parse that text to derive a structured justification.
- Scarthgap retains legacy `cve-check`; its adapter does not merge an sbom-cve-check
  report. The layer adds the `version-not-in-range` keyword to the Scarthgap status map
  so recipes can use the same exemption as on newer releases.

## Considered options

Supplying `code_not_present` for every otherwise-unjustified `not_affected` statement,
unconditionally or behind a DependencyTrack compatibility flag, satisfies the schema hint
at the price of an unsupported assertion: `upstream-wontfix` and generic ignores routinely
describe acknowledged vulnerabilities. Emitting an empty string or `null` instead of
omitting the field is invalid against the schema's enum. The CycloneDX enum has no generic
risk-acceptance justification and `will_not_fix` is a response, not a justification, so
neither an invented value nor a mitigating-control claim would map faithfully.

The [CycloneDX schema](https://cyclonedx.org/docs/1.6/json/#vulnerabilities_items_analysis_justification)
defines the enumeration. See the [README](../../README.md#cve_status-in-vex) for
Scarthgap's recipe status mapping.
