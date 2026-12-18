# SPDX-License-Identifier: MIT
"""Conservative kernel source matching, independent of BitBake's release API.

DWARF source lists are evidence, not a complete inventory. Only exact C files
with a unique existing source/build mapping may cause automatic exclusions.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import shlex


def exact_relative_path(path):
    return (isinstance(path, str) and bool(path)
            and all(part not in ("", ".", "..")
                    and re.fullmatch(r"[A-Za-z0-9_.+-]+", part)
                    for part in path.split("/")))


class SourcePaths:
    """Resolve CVE and debug-source paths against source/build roots.

    A unique mapping is a (root_relative_path, physical_path) tuple. The
    relative path describes a kernel source or known sysroot header in
    diagnostics; the canonical physical path identifies compiled files,
    including symlink aliases. Missing, unsupported or ambiguous mappings
    return None.
    """

    def __init__(self, roots, source_package_prefix=None, kernel_src_path=None, debug_prefix_map="",
                 external_header_roots=()):
        self.roots = sorted({os.path.abspath(root) for root in roots if root})
        self.external_header_roots = sorted({os.path.abspath(root)
                                             for root in external_header_roots if root})
        self.source_package_prefix = source_package_prefix
        self.kernel_src_path = kernel_src_path
        self.prefix_maps = []
        for flag in shlex.split(debug_prefix_map):
            if flag.startswith(("-fdebug-prefix-map=", "-ffile-prefix-map=")):
                old, sep, new = flag.split("=", 1)[1].partition("=")
                if sep and os.path.isabs(old) and os.path.isabs(new):
                    self.prefix_maps.append((old, new))

    @staticmethod
    def suffix(path, root):
        root = root.rstrip("/") + "/"
        return path[len(root):] if path.startswith(root) else None

    def _physical(self, path):
        matches = set()
        path = os.path.abspath(path)
        for root in self.roots:
            relative = self.suffix(path, root)
            if relative and os.path.isfile(path):
                # Compare physical files too, so a compiled symlink alias cannot
                # make the original source appear absent.
                matches.add((relative, os.path.realpath(path)))
        # GCC intrinsics can put toolchain headers into kernel DWARF. Resolve
        # only existing headers from the recipe's known sysroots; an unknown
        # source or any external C translation unit must still fail closed.
        if path.endswith('.h'):
            for root in self.external_header_roots:
                relative = self.suffix(path, root)
                if relative and os.path.isfile(path):
                    matches.add((relative, os.path.realpath(path)))
        return matches

    def affected(self, path):
        """Map an exact kernel-relative C path from a CVE record, or return None."""
        if not exact_relative_path(path) or not path.endswith(".c"):
            return None
        matches = set()
        for root in self.roots:
            matches.update(self._physical(os.path.join(root, path)))
        return next(iter(matches)) if len(matches) == 1 else None

    def compiled(self, path):
        """Map a debug-source path using known prefixes, or return None."""
        if not isinstance(path, str) or not path or "\x00" in path:
            return None
        matches = set()
        if os.path.isabs(path):
            paths = {path}
            if path.endswith('.h'):
                # OE removes recipe-sysroot prefixes from compiler headers.
                paths.update(os.path.join(root, path.lstrip('/'))
                             for root in self.external_header_roots)
            # Reverse known compiler prefix mappings, never guess a suffix.
            for old, new in self.prefix_maps:
                suffix = self.suffix(path, new)
                if suffix is not None:
                    paths.add(os.path.join(old, suffix))
            if self.kernel_src_path:
                suffix = self.suffix(path, self.kernel_src_path)
                if suffix is not None:
                    paths.update(os.path.join(root, suffix) for root in self.roots)
            for candidate in paths:
                matches.update(self._physical(candidate))
        else:
            relatives = {path}
            if self.source_package_prefix:
                suffix = self.suffix(path, self.source_package_prefix)
                if suffix is not None:
                    relatives.add(suffix)
            for relative in relatives:
                for root in self.roots:
                    matches.update(self._physical(os.path.join(root, relative)))
        return next(iter(matches)) if len(matches) == 1 else None


def kernel_source_snapshot(paths):
    """Identify the retained trees and collect candidate paths for assessment."""
    def walk_error(error):
        raise error

    digest = hashlib.sha256()
    candidates = set()
    for root in paths.roots:
        info = os.stat(root)
        digest.update(os.fsencode(repr((root, info.st_dev, info.st_ino))))
        for directory, subdirs, filenames in os.walk(root, onerror=walk_error):
            subdirs[:] = sorted(name for name in subdirs if name != ".git")
            for name in sorted(filenames):
                if not name.endswith((".c", ".h")) and name != ".config":
                    continue
                path = os.path.join(directory, name)
                try:
                    info = os.stat(path)
                except FileNotFoundError:
                    if os.path.islink(path):
                        continue
                    raise
                # ctime detects local edits even if the original mtime is restored.
                digest.update(os.fsencode(repr((path, os.path.realpath(path), info.st_dev,
                                               info.st_ino, info.st_size, info.st_ctime_ns))))
                if name.endswith(".c"):
                    candidates.add(os.path.relpath(path, root))
    return digest.hexdigest(), candidates


def read_kernel_cve_facts(path, version):
    """Reject the entire cache entry if any part of the evidence is invalid."""
    facts = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(facts, dict) or set(facts) != {"version", "protected_ids", "uncompiled_sources"}:
        raise ValueError("unexpected kernel evidence format")
    if not isinstance(version, str) or not version or facts["version"] != version:
        raise ValueError("kernel version does not match CVE_VERSION")
    ids = facts["protected_ids"]
    if not isinstance(ids, list) or not all(isinstance(item, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", item)
                                            for item in ids):
        raise ValueError("invalid protected_ids")
    files = facts["uncompiled_sources"]
    if not isinstance(files, list) or not all(exact_relative_path(item) and item.endswith(".c")
                                              for item in files):
        raise ValueError("invalid uncompiled_sources")
    return facts


def compiled_source_paths(compiled_sources, paths, log):
    """Resolve debug paths while the kernel recipe's sysroots are available."""
    prefix = "CYCLONEDX_VEX_ADD_KERNEL_CVE: "
    if not compiled_sources:
        log("warn", prefix + "no compiled-source debug information; check kernel packaging/source extraction; leaving CVE assessments unchanged")
        return set()
    compiled = set()
    for source in compiled_sources:
        mapped = paths.compiled(source)
        if mapped is None:
            log("warn", prefix + "unmapped or ambiguous debug source %r; check source/build paths and DEBUG_PREFIX_MAP; leaving CVE assessments unchanged" % source)
            return set()
        compiled.add(mapped[1])
    return compiled


def uncompiled_c_files(compiled, paths, candidates):
    """Find unambiguous uncompiled C paths in the retained kernel trees."""
    uncompiled = []
    for path in sorted(candidates):
        mapped = paths.affected(path)
        if mapped is not None and mapped[1] not in compiled:
            uncompiled.append(path)
    return uncompiled


def affected_c_files(record, uncompiled):
    """All affected entries must name C files recorded as uncompiled."""
    containers = record.get("containers", {})
    if not isinstance(containers, dict):
        return None
    cna = containers.get("cna", {})
    if not isinstance(cna, dict):
        return None
    entries = cna.get("affected")
    if not isinstance(entries, list) or not entries:
        return None
    # Do not overlook affected paths supplied by an additional data provider.
    providers = containers.get("adp", [])
    if not isinstance(providers, list):
        return None
    for adp in providers:
        if not isinstance(adp, dict):
            return None
        if "affected" in adp:
            extra = adp["affected"]
            if not isinstance(extra, list) or not extra:
                return None
            # A supplier ADP lists the supplier's own products that embed Linux; it says nothing about kernel files.
            if adp.get("x_adpType") == "supplier":
                extra = [entry for entry in extra if not isinstance(entry, dict)
                         or (entry.get("vendor"), entry.get("product")) == ("Linux", "Linux")]
            entries = entries + extra
    files = set()
    for entry in entries:
        if (not isinstance(entry, dict)
                or entry.get("vendor") != "Linux" or entry.get("product") != "Linux"):
            return None
        program_files = entry.get("programFiles")
        if not isinstance(program_files, list) or not program_files:
            return None
        for path in program_files:
            if not isinstance(path, str) or path not in uncompiled:
                return None
            files.add(path)
    return files or None


def find_exclusions(datadir, uncompiled_sources, version, matcher,
                    protected_ids=(), log=lambda level, message: None):
    """Return candidate CVE IDs/details; leave every uncertain case unchanged.

    The caller supplies OE-Core's module for version matching. Keeping that API
    and recipe-side collection separate from assessment simplifies backports.
    """
    prefix = "CYCLONEDX_VEX_ADD_KERNEL_CVE: "
    uncompiled = set(uncompiled_sources)
    if not uncompiled:
        return {}
    try:
        kernel_version = matcher.Version(version.split("+git")[0])
    except (ValueError, TypeError, AttributeError):
        log("warn", prefix + "unrecognized kernel version %r; leaving CVE assessments unchanged" % version)
        return {}

    exclusions = {}
    records = {}
    # A duplicate ID is ambiguous even if one of the records appears eligible.
    for filename in sorted(Path(datadir).rglob("CVE-*.json")):
        records.setdefault(filename.stem, []).append(filename)
    protected_ids = set(protected_ids)
    match_version = matcher.get_cpe_applicability
    for cve_id, filenames in records.items():
        if (cve_id in protected_ids or len(filenames) != 1
                or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id)):
            continue
        try:
            record = json.loads(filenames[0].read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            log(2, prefix + "retaining %s: cannot read CVE record (%s)" % (cve_id, error))
            continue
        if not isinstance(record, dict):
            continue
        metadata = record.get("cveMetadata", {})
        if (not isinstance(metadata, dict) or metadata.get("state") != "PUBLISHED"
                or metadata.get("cveId") != cve_id):
            continue
        affected = affected_c_files(record, uncompiled)
        if not affected:
            continue
        # OE's matcher expects well-formed CVE version metadata. Limit handling
        # of malformed data to this boundary so local assessment errors surface.
        try:
            applicability = match_version(record, kernel_version)
        except (ValueError, TypeError, KeyError, IndexError, AttributeError) as error:
            log(2, prefix + "retaining %s: cannot match CVE version metadata (%s)" % (cve_id, error))
            continue
        if applicability[0] is not True:
            continue
        exclusions[cve_id] = (
            "C-only DWARF heuristic: affected files absent from the normalized "
            "compiled-source list: " + ", ".join(sorted(affected)))
    return exclusions
