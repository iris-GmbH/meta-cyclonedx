#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic backport engine for the meta-cyclonedx backport skill.

Stdlib-only Python >= 3.11.  Every subcommand prints exactly one JSON
report on stdout and exits ``0`` (complete), ``1`` (incomplete or
awaiting a decision) or ``2`` (stopped: ineligible source, unusable
release table, unreachable refs).  All external dependencies are
injection seams: ``--repo``/``META_CX_REPO``,
``--release-table``/``META_CX_RELEASE_TABLE``,
``--check-command``/``META_CX_CHECK_COMMAND``, ``gh`` from ``PATH``,
and ``--decision``.  The live Yocto release table is the default; an
unfetchable or uninterpretable table stops the run - there is never a
fallback to a stale branch list.

Targets are the currently supported series of the live release table;
``--target`` restricts them (everything left out is reported
``excluded``), ``--include-eol`` adds one end-of-life series without
hiding its status, and a change already on a release - by patch-id or
by the content of the paths it touches - is reported
``already-backported`` instead of committed twice.

Safety rails held by this engine: source must sit in freshly fetched
development history; refs are fetched before use and the tip that
matters is the ref the fetch wrote, never the earlier ``ls-remote``
advertisement (anonymous HTTPS retry on SSH auth failure, remote
configuration untouched); the maintained remote is *chosen* - an
explicit ``--remote``/``META_CX_REMOTE``, the remote whose URL is the
canonical repository, else ``upstream``, else ``origin``; one
worktree + ``backport/<short-sha>-<release>`` branch per target cut from the fetched release tip, and a re-run continues that branch
when it already holds exactly this prepared work instead of refusing or
duplicating it; ``git cherry-pick -x`` provenance with the source pull
request and a ``+semver:`` trailer that mirrors the source's own or
derives feature/patch from what it does; the renderer
(``lib/meta_cyclonedx.py``, ADR-0014) must be byte-identical to the
development tip before a branch may be published; pushes create refs and
never move one - an existing remote branch of that name is reported and
left alone; PRs only for published branches; permission denials are
reported, never fatal.  A release the table lists but the remote has no
branch for is reported ``missing`` and never created; the other targets
keep going.  The release table's *current* section alone decides what is
supported; the page's other sections are consulted only to resolve a series
the caller named explicitly with ``--include-eol``, reported with their real
end-of-life status and never as supported - a page without an identifiable
current section still stops the run.

A change can also depend on something this repository does not provide - an
upstream-layer variable, class, recipe or function.  What a change references
is read from its own lines; whether a given release's upstream provides it is
never assumed, it is *declared* by the caller in a JSON facts file
(``--layer-facts``/``META_CX_LAYER_FACTS``) that the agent fills in after
checking that release's layer revisions.  Declared gaps the change actually
uses make that target ``awaiting-decision``: it is assessed and reported with
effort, required changes, testing needs, risks, burden and a recommendation,
and nothing is created for it until ``--decision REL=backport|skip`` arrives.
``backport`` needs the release-specific adaptation as a reviewable patch
(``--adaptation REL=<patch>``) committed separately from the requested change;
``skip`` leaves the feature unexposed in the adapter and prepares only the
shared renderer sync.  Undeclared facts mean no obstacle, never a guess.

Renderer parity (ADR-0014) can only come from development.  Where byte
identity needs renderer commits that are already on development but are not
part of the requested change, those commits are listed in
``renderer.dev_only_commits`` and the extra scope is imported only when
``--approve-renderer-scope`` records the maintainer's approval; without it
nothing is created.  Renderer behaviour a release needs that development does
not have at all is prepared on a development-based prerequisite branch
(``--renderer-prerequisite REL=<patch>``) while the affected releases are
``paused``; ``--resume-prerequisite <branch|sha>`` refetches development and
continues only when that commit is an ancestor of the fetched development
tip, and stays paused otherwise.  A release-only renderer edit is never a
finished backport.
"""
import argparse
import html
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

LIVE_RELEASE_TABLE_URL = "https://www.yoctoproject.org/development/releases/"
#: The maintained repository whose branches a backport is meant for; a remote
#: whose URL names it is preferred over whatever the clone happens to call
#: ``origin`` (ADR-0013 keeps the release branches on this one repository).
CANONICAL_REPO_SLUG = "iris-GmbH/meta-cyclonedx"
#: Environment and flag naming the remote to publish to, for clones whose
#: ``origin`` is a fork.
REMOTE_ENV = "META_CX_REMOTE"
DEFAULT_CHECK_COMMAND = "python3 -m pytest -q"
RENDERER_PATH = "lib/meta_cyclonedx.py"
WORKTREES_DIRNAME = ".backport"
FETCHED_REF_NS = "refs/backport-fetched"
YOCTO_ACCEPTANCE_REASON = (
    "kas acceptance builds need a BitBake workspace and the self-hosted "
    "acceptance runners (docs/testing.md); they were not executed by this run"
)
PR_SOURCE_RE = re.compile(
    r"(?:#(?P<a>\d+)|(?:pr|pull)/(?P<b>\d+)"
    r"|https?://[^/]+/[^/]+/[^/]+/pull/(?P<c>\d+)"
    r"|refs/pull/(?P<d>\d+)/head)$",
    re.IGNORECASE,
)
DENIAL_MARKERS = (
    "permission denied", "denied to", "permission to", "403",
    "authentication failed",
)
FETCH_AUTH_MARKERS = (
    "permission denied (publickey)", "correct access rights",
    "could not read from remote repository", "authentication failed",
    "invalid user", "ssh:",
)
SEMVER_TRAILER_RE = re.compile(r"^\+semver:", re.MULTILINE)

#: Names a change references from *outside* this repository: BitBake variable
#: expansions, ``d.getVar("…")`` style lookups, ``bb.*``/``oe.*`` python calls,
#: ``inherit``-ed classes and ``require``/``include``-d files.  What the layer
#: itself defines is filtered out again, so what remains is a genuine
#: third-party/upstream-layer dependency of the change.
NAME_REF_RES = (
    re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}"),
    re.compile(r"\b(?:get|set|del)(?:Var|VarFlag)\(\s*[\"']"
               r"([A-Za-z_][A-Za-z0-9_]*)[\"']"),
    re.compile(r"\b(?:bb|oe)(?:\.[A-Za-z_][A-Za-z0-9_]*)+"),
    #: ``inherit a b``, ``require x.inc y.inc`` and ``include z`` name every
    #: item on the line, not just the first: a gap declared on the second
    #: class a change inherits is still a gap it has.
    re.compile(r"^(inherit(?:_defer|_class)?|require|include)\s+(.+)$"),
)
#: Keywords that introduce a list of names on one line.
LIST_REF_KEYWORDS = ("inherit", "inherit_defer", "inherit_class", "require",
                     "include")
#: Variables BitBake itself defines; listing them as upstream requirements
#: would only be noise (they are never release-specific gaps in practice).
BUILTIN_VARS = frozenset("""
B BP BUILD_ARCH BUILD_OS BUILD_SYS CLDATE CLIDATE CURDATE CVSDATE D DEPENDS
DESCRIPTION DL_DIR EXTENDPKGV EXTENDPKGVEXTEND FILES HOME INC_PR LDFLAGS
LICENSE LOCALSTATE_DIR MACHINE MKDIRFLAGS NICE_CC PN PV PR PRSERV
RRECOMMENDS
RDEPENDS S STATEDIR SYS SYSROOT T TARGET_ARCH TARGET_OS TARGET_SYS TEMP
TRANSLATED_TARGET_ARCH UNPACKDIR USERDATE WEEK VALGRINDARCH WORKDIR
""".split())
#: A line that *sets* something (BitBake assignment, python, shell function).
ASSIGNMENT_RE = re.compile(
    r"^\s*[A-Za-z_][A-Za-z0-9_.\-]*(\[[^\]]*\])?\s*(\?{1,2}|[:+._]|=_=)?=")

#: What a name in an ``inherit``/``require``/``include`` list may look like;
#: trailing comments, operators or flags on such a line are not names.
REFERENCE_TOKEN = re.compile(r"[A-Za-z0-9._/-]+")

#: One assignment of a value to a variable, so the value a variable holds at
#: the *end* of a file can be read back out of it.
ASSIGN_LINE_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_.\-]*(?:\[[^\]]*\])?)\s*"
    r"(\?{1,2}|[:+._]|=_=)?=\s*(.*?)\s*(?:\s#.*)?$")


def effective_assignments(text):
    """``{variable: value}`` as the file leaves them at its end.

    BitBake assigns in file order, so a plain assignment of a name is won by
    the last one; ``?=`` takes effect immediately and only where the name has
    no value yet, so its *first* line wins.  ``??=`` (the weak default) is
    applied only at the *end* of the parse and yields to any strong assignment,
    so among several weak ones the *last* wins (bitbake-user-manual, "Setting
    a weak default value"); an append operator over a name that is only weakly
    defaulted keeps the recorded value."""
    strong = {}
    weak = {}
    for line in text.splitlines():
        match = ASSIGN_LINE_RE.match(line)
        if not match:
            continue
        name, operator, value = match.groups()
        if operator == "??":
            weak[name] = value
        elif operator == "?":
            strong.setdefault(name, value)
        elif operator in (":append", "+", ".", "_", "=_=") \
                and name in strong:
            continue
        else:
            strong[name] = value
    return {**weak, **strong}

#: The file a unified diff header says a patch changes.
PATCH_PATH_RE = re.compile(r"^(?:---|\+\+\+)\s+(?:a/|b/)?(\S+)")


def _run(args, cwd=None, stdin=None, shell=False, env=None, binary=False):
    return subprocess.run(args, cwd=str(cwd) if cwd else None, input=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=not binary, shell=shell, env=env)


#: The headings and anchors that introduce the table of *currently* relevant
#: releases.  The page also carries a "Previous Release Series" table; that
#: one is history, and reading releases out of it would invent support for a
#: series the project no longer maintains.
CURRENT_SECTION_MARKERS = ("current release", "current supported", "current")


def is_current_section(label):
    low = (label or "").lower().replace("-", " ")
    return any(marker in low for marker in CURRENT_SECTION_MARKERS)


def local_path(value):
    """A filesystem path given to a flag, made absolute where it was not, so a
    resumed run reaches the same file from another directory; a URL or a command
    string is returned unchanged."""
    text = str(value) if value is not None else None
    if not text or "://" in text:
        return text
    return str(Path(text).expanduser().resolve())


class TableGrabber(HTMLParser):
    """Collects every <table> of a document with where on the page it sits.

    Each entry is ``{"rows": [...], "label": "<anchor id> <heading text>"}``:
    which section a table belongs to is what decides whether its rows may be
    read at all, so the parser keeps the headings and ``id`` attributes it
    sees on the way there."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self.labels = []
        self._table = None
        self._row = None
        self._cell = None
        self._heading = None
        self._in_heading = False
        self._table_id = ""
        self._last_heading = ""

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self._table = []
            self._table_id = dict(attrs).get("id") or ""
        elif tag == "a" and self._table is None:
            anchor = dict(attrs).get("id") or dict(attrs).get("name") or ""
            if anchor:
                self.labels.append(anchor)
                self._last_heading = anchor
        elif tag in ("h1", "h2", "h3", "h4") and self._table is None:
            self._in_heading = True
            self._heading = []
        elif tag == "tr" and self._table is not None:
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag):
        if tag in ("td", "th") and self._cell is not None:
            self._row.append(html.unescape("".join(self._cell)).strip())
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self._table.append(self._row)
            self._row = None
        elif tag in ("h1", "h2", "h3", "h4") and self._in_heading:
            heading = "".join(self._heading).strip()
            self.labels.append(heading)
            self._last_heading = heading
            self._in_heading = False
        elif tag == "table" and self._table is not None:
            # the heading or anchor this table sits under decides whether its
            # rows may be read at all; the labels list remembers that the
            # page has sections, whatever they are called
            self.tables.append({"rows": self._table,
                                "label": f"{self._table_id} "
                                         f"{self._last_heading}"})
            self._table = None

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)
        elif self._in_heading:
            self._heading.append(data)


def classify_status(status_text):
    low = status_text.lower()
    if "eol" in low or "end of life" in low:
        return "end-of-life"
    if "active development" in low:
        return "development"
    if "lts" in low or "stable" in low:
        return "supported"
    return None


def _rows_from_table(rows):
    """Turn one table's rows into release records or None if unusable."""
    header_idx = None
    for i, row in enumerate(rows):
        lowered = [c.lower() for c in row]
        if any("codename" in c for c in lowered) and any(
                "status" in c for c in lowered):
            header_idx = i
            break
    if header_idx is None:
        return None
    header = [c.lower() for c in rows[header_idx]]

    def col(*needles):
        for j, cell in enumerate(header):
            if all(n in cell for n in needles):
                return j
        return None

    name_c = col("codename")
    status_c = col("status")
    series_c = col("series", "version")
    if series_c is None:
        series_c = col("series")
    records = []
    for row in rows[header_idx + 1:]:
        if name_c is None or len(row) <= max(name_c, status_c):
            return None
        status_text = row[status_c].strip()
        role = classify_status(status_text)
        if role is None:
            return None
        records.append({
            "release": re.sub(r"[^a-z0-9-]", "", row[name_c].strip().lower()),
            "codename": row[name_c].strip(),
            "series": row[series_c].strip() if series_c is not None
            and len(row) > series_c else "",
            "status": status_text,
            "role": role,
        })
    return records


def parse_release_table(text):
    """The releases of the page's *current* section, or None.

    Only that one table is ever read: merging every table on the page lets a
    malformed current table "survive" through the historical one, which would
    report a page full of end-of-life series as a healthy release table.  A
    page with no current section, or whose current table cannot be read, is
    unusable and stops the run; a page that carries no section headings at all
    (a plain table dump) is read as one table."""
    try:
        grabber = TableGrabber()
        grabber.feed(text)
    except Exception:
        grabber = None
    if grabber is not None and grabber.tables:
        current = [table for table in grabber.tables
                   if is_current_section(table["label"])]
        if current:
            for table in current:
                parsed = _rows_from_table(table["rows"])
                if parsed:
                    return parsed
            return None
        if grabber.labels:
            # the page is organised into sections and none of them is the
            # current release series: there is nothing here to read
            return None
        for table in grabber.tables:
            parsed = _rows_from_table(table["rows"])
            # an unlabelled table may only stand in for the current section
            # if it *says* it is current: a row in Active Development is the
            # page's own claim.  A previous-series table takes the same shape
            # and must never be read as the supported set.
            if parsed and _is_self_identified_current(parsed):
                return parsed
        return None
    # Markdown pipe tables (the site also serves the table as Markdown)
    return _parse_markdown_tables(text)


def parse_previous_releases(text):
    """Rows of the page's sections *other* than the current one.

    These rows never become targets on their own, and they never substitute
    for a current section that cannot be read; they are consulted only to
    resolve a series the caller named explicitly with ``--include-eol``, so a
    request for a series the live page lists under "Previous Release Series"
    is answered with its real end-of-life status instead of "missing"."""
    try:
        grabber = TableGrabber()
        grabber.feed(text)
    except Exception:
        return []
    if grabber.tables:
        records = []
        for table in grabber.tables:
            if is_current_section(table["label"]):
                continue
            records.extend(_rows_from_table(table["rows"]) or [])
        return records
    return [row for label, block in _md_sections(text)
            if not is_current_section(label)
            for parsed in [_rows_from_table(_md_rows(block)) or []]
            for row in parsed]


def _md_sections(text):
    """``(heading, pipe-table lines)`` blocks of a Markdown page, in order."""
    sections = []
    label, block = "", []
    for line in text.splitlines() + ["", ""]:
        if line.lstrip().startswith("#"):
            if block:
                sections.append((label, block))
                block = []
            label = line.lstrip("#").strip()
        elif line.lstrip().startswith("|"):
            block.append(line)
        elif block:
            sections.append((label, block))
            block = []
    return sections


def _parse_markdown_tables(text):
    """Rows of the current section's pipe table, or None."""
    sections = _md_sections(text)
    if not sections:
        return None
    labelled = [label for label, _ in sections if label]
    current = [(label, rows) for label, rows in sections
               if is_current_section(label)]
    if current:
        for _, rows in current:
            parsed = _rows_from_table(_md_rows(rows))
            if parsed:
                return parsed
        return None
    if labelled:
        # the page is organised into sections and none of them is the current
        # release series: there is nothing here to read
        return None
    for _, rows in sections:
        parsed = _rows_from_table(_md_rows(rows))
        # same rule as for HTML: an unlabelled table is current only when it
        # self-identifies as such with an Active Development row
        if parsed and _is_self_identified_current(parsed):
            return parsed
    return None


def _is_self_identified_current(records):
    """Whether an unlabelled table declares itself current by carrying a
    row in Active Development - the current section's own signal."""
    return any(record["role"] == "development" for record in records)


def _md_rows(block):
    rows = []
    for line in block:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and all(set(c) <= set("-: ") for c in cells):
            continue  # | --- | --- | separator
        rows.append(cells)
    return rows


def https_fallback_url(url):
    m = re.match(r"(?:ssh://)?[^@]+@([^/:]+)[:/](.+?)/?$", url)
    if not m:
        return None
    return f"https://{m.group(1)}/{m.group(2)}"


def repo_slug(url):
    m = re.search(r"github\.com[:/]([^/]+)/(.+?)(?:\.git)?/?$", url)
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    name = url.rstrip("/").split("/")[-1]
    return name[:-4] if name.endswith(".git") else name


def choose_remote(urls, wanted=None):
    """Which of a clone's remotes is the maintained one: ``(name, reason)``.

    ``origin`` is not the answer just because it is called that: in a fork
    layout ``origin`` is somebody's fork and publishing there publishes work
    nobody sees.  An explicit ``--remote``/``META_CX_REMOTE`` wins, then the
    remote whose URL is the canonical repository, then ``upstream``, then
    ``origin``; the first remote configured is the last resort.  Choosing is
    all this does - remotes are never added, renamed or re-pointed."""
    if wanted:
        return (wanted, f"named by --remote/{REMOTE_ENV}") if wanted in urls \
            else (None, f"no remote {wanted} is configured here")
    canonical = [name for name, url in sorted(urls.items())
                 if repo_slug(url).lower() == CANONICAL_REPO_SLUG.lower()]
    if canonical:
        return canonical[0], (f"the remote for the canonical repository "
                              f"{CANONICAL_REPO_SLUG}")
    for name in ("upstream", "origin"):
        if name in urls:
            return name, (f"no remote carries the canonical repository url; "
                          f"{name} is the conventional maintained remote")
    name = sorted(urls)[0]
    return name, ("no remote is named upstream or origin and none carries the "
                  "canonical repository url; the only remote configured is "
                  "used")


def is_denied(stderr_text):
    low = stderr_text.lower()
    return any(marker in low for marker in DENIAL_MARKERS)

def patch_touches(patch, path):
    """Whether a patch file touches ``path``, read from its own diff headers.
    Used to catch a release-specific adaptation that reaches into the shared
    renderer, which ADR-0014 keeps development-only."""
    try:
        text = Path(patch).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(match and match.group(1).lstrip("./") == path
               for match in (PATCH_PATH_RE.match(line)
                             for line in text.splitlines()))


def definition_pattern(name):
    """Matches ``name`` in a *defining* position: assigned, ``def``/``class``,
    or a BitBake/python function body."""
    n = re.escape(name)
    return (rf"(^|[^A-Za-z0-9_.$/+-]){n}(\[[^\]]*\])?[ \t]*"
            rf"(\?{{1,2}}|[:+._]|=_=)?[ \t]*=[ \t]*[^=]"
            rf"|(^|[ \t])(def|class)[ \t]+{n}\b"
            rf"|(^|[ \t]){n}\(\)[ \t]*\{{")


def referenced_pattern(name):
    return r"\b" + re.escape(name) + r"\b"


def referenced_names(line):
    """Upstream-looking names a line of BitBake or python refers to."""
    found = []
    for pattern in NAME_REF_RES:
        for match in pattern.findall(line):
            if isinstance(match, tuple):
                names = (match[1].split() if match[0] in LIST_REF_KEYWORDS
                         else [match[0] or ""])
            else:
                names = [match]
            for name in names:
                name = name.split("#", 1)[0].strip()
                if name and REFERENCE_TOKEN.fullmatch(name) \
                        and name not in found:
                    found.append(name)
    return found


def normalise_layer_facts(data):
    """``{"releases": {"scarthgap": {"missing": [...]}}}`` in any spelling of
    the keys; ``missing`` items may be names or objects."""
    releases = {}
    raw = (data.get("releases") or {}) if isinstance(data, dict) else {}
    if not isinstance(raw, dict):
        raise ValueError('"releases" must be an object keyed by release')
    for release, entry in raw.items():
        if isinstance(entry, list):
            entry = {"missing": entry}
        if not isinstance(entry, dict):
            raise ValueError(f"layer facts for {release} must be an object "
                             "or a list of missing names")
        entry = {str(k).lower().replace("-", "_"): v
                 for k, v in entry.items()}
        missing = entry.get("missing") or entry.get("lacks") or []
        if isinstance(missing, str):
            missing = [missing]
        if not isinstance(missing, list):
            raise ValueError(f"the missing dependencies of {release} must be "
                             "a list")
        normalised = []
        for item in missing:
            if isinstance(item, str):
                item = {"name": item}
            if not isinstance(item, dict) or not item.get("name"):
                raise ValueError(f"every missing dependency of {release} "
                                 "needs a name")
            item = {str(k).lower().replace("-", "_"): v
                    for k, v in item.items()}
            normalised.append({
                "name": str(item["name"]),
                "provided_by": item.get("provided_by")
                or item.get("since") or item.get("provided"),
                "fallback": item.get("fallback") or item.get("workaround"),
                "note": item.get("note") or item.get("evidence"),
            })
        revisions = entry.get("revisions") or entry.get("layer_revisions") or {}
        if isinstance(revisions, (str, int)):
            revisions = {"layer": str(revisions)}
        if not isinstance(revisions, dict):
            raise ValueError(f"the layer revisions of {release} must be an "
                             "object or a string")
        releases[str(release).lower()] = {
            "missing": normalised,
            "revisions": {str(k): str(v) for k, v in revisions.items()},
        }
    return releases


class Backport:
    def __init__(self, args):
        self.args = args
        self.repo = Path(args.repo).resolve()
        self.git_cwd = self.repo
        self.report = {
            "status": "complete",
            "reason": "",
            "source": None,
            "development_branch": None,
            "remote": None,
            "release_table": None,
            "targets": [],
            "excluded": [],
            "missing": [],
            "dependencies": None,
            "prerequisite": None,
        }
        self.stopped = False
        self.heads = {}
        self.fetch_url = None
        self.origin_name = None
        self.origin_url = None
        self.remote_reason = ""
        self.decisions = {}
        for spec in getattr(args, "decision", []):
            release, _, value = spec.partition("=")
            self.decisions[release.strip().lower()] = value
        self.adaptations = {}
        for spec in getattr(args, "adaptation", []):
            release, _, path = spec.partition("=")
            self.adaptations[release.strip().lower()] = path.strip()
        self.prereq_patches = {}
        for spec in getattr(args, "renderer_prerequisite", []):
            release, _, path = spec.partition("=")
            self.prereq_patches[release.strip().lower()] = path.strip()
        self.prerequisite_error = None
        self.landing_unverifiable = False
        self.pr_head_fetched = False
        self.prereq_branch = None
        self.prereq_worktree = None
        self.prereq_pending = None
        self.facts = {"status": "not-provided", "source": None, "releases": {}}
        self._requirements = None

    # --- helpers ----------------------------------------------------------

    def git(self, *args, cwd=None, stdin=None, env=None, binary=False):
        merged = dict(os.environ, **(env or {})) if env else None
        return _run(["git", *args], cwd=cwd or self.git_cwd, stdin=stdin,
                    env=merged, binary=binary)

    def source_diff(self, commit, *extra):
        """The diff one source commit brings over its first parent.  ``git
        show`` on a merge prints the combined diff, which hides everything
        a parent introduced on its own - the content that landed is the
        diff between the first parent and the merge, whatever the shape of
        the merge."""
        parents = (self.out("rev-list", "--parents", "-1", commit["id"])
                   or "").split()
        if len(parents) >= 3:
            return self.git("diff", "--format=", *extra,
                            f"{commit['id']}^1", commit["id"])
        return self.git("show", "--format=", *extra, commit["id"])

    def out(self, *args, cwd=None, env=None):
        r = self.git(*args, cwd=cwd, env=env)
        return r.stdout.strip() if r.returncode == 0 else None

    def fetched_ref(self, branch):
        """The oid the namespaced fetch of ``branch`` actually wrote."""
        return self.out("rev-parse", "--verify", "--quiet",
                        f"{FETCHED_REF_NS}/{branch}^{{commit}}")

    def blob(self, rev, path):
        """Blob id of ``path`` in ``rev``, or None when it is not there."""
        r = self.git("rev-parse", "--verify", "--quiet", f"{rev}:{path}")
        return (r.stdout.strip() or None) if r.returncode == 0 else None

    def path_state(self, rev, path):
        """``(mode, type, blob id)`` of ``path`` in ``rev``, None when absent.
        A mode is part of a change: a commit that only gained the executable
        bit changed something a blob comparison cannot see."""
        r = self.git("ls-tree", rev, "--", path)
        if r.returncode != 0 or not r.stdout.strip():
            return None
        meta, sep, name = r.stdout.partition("\t")
        fields = meta.split()
        if len(fields) < 3 or not sep or name.rstrip("\n").rstrip("/") != path:
            return None
        return (fields[0], fields[1], fields[2])

    def touched_paths(self, commits):
        """Paths the source change touches, in first-touched order.  A merge is
        measured against its first parent like every other question about what
        landed: content a parent introduced on its own is part of the change
        too, and a ``diff-tree`` on a merge shows nothing at all (round 5)."""
        paths = []
        for commit in commits:
            listing = self.git("diff", "--name-only",
                               f"{commit['id']}^1", commit["id"])
            if listing.returncode != 0:
                listing = self.git("diff-tree", "-r", "--no-commit-id",
                                   "--name-only", commit["id"])
            if listing.returncode != 0:
                return None
            for line in listing.stdout.splitlines():
                if line and line not in paths:
                    paths.append(line)
        return paths

    def stop(self, reason):
        self.stopped = True
        self.report["status"] = "stopped"
        self.report["reason"] = reason

    def add_missing(self, release, reason):
        """Record a release the run cannot reach, once per release."""
        if not any(entry["release"] == release
                   for entry in self.report["missing"]):
            self.report["missing"].append({"release": release,
                                           "reason": reason})

    def note(self, text):
        print(f"backport: {text}", file=sys.stderr)

    def mark(self, reason):
        if not self.stopped and self.report["status"] == "complete":
            self.report["status"] = "incomplete"
            if reason:
                self.report["reason"] = reason

    def new_target(self, release, series, status_text, decision):
        target = {
            "release": release, "series": series, "status_text": status_text,
            "decision": decision, "branch": None, "worktree": None,
            "commit": None, "reason": "", "outcome": "pending",
            "equivalence": {"checked": False, "equivalent": False},
            "already_applied": [],
            "assessment": None, "adaptation": None,
            "renderer": {},
            "checks": [],
            "push": {"attempted": False, "result": "not-attempted",
                     "remote": "origin", "remote_branch": None, "detail": ""},
            "pull_request": {"attempted": False, "result": "not-attempted",
                             "url": None, "base": release, "detail": ""},
        }
        self.report["targets"].append(target)
        return target

    # --- phases ------------------------------------------------------------

    def probe(self):
        if not self.repo.is_dir() or self.git(
                "rev-parse", "--git-dir").returncode != 0:
            self.stop(f"{self.repo} is not a git repository")
            return False
        name, url = self.pick_remote()
        if not url:
            return False
        self.origin_name, self.origin_url = name, url
        self.report["remote"] = {"name": name, "url": url,
                                 "resolution": self.remote_reason}
        probe = self.git("ls-remote", "--symref", "--heads", url)
        used = url
        if probe.returncode != 0:
            alt = https_fallback_url(url)
            if alt and any(m in probe.stderr.lower()
                           for m in FETCH_AUTH_MARKERS):
                self.note(f"ssh access failed, retrying with anonymous https "
                          f"{alt} (remote configuration unchanged)")
                probe = self.git("ls-remote", "--symref", "--heads", alt)
                used = alt
            if probe.returncode != 0:
                self.stop("cannot list refs on the maintained remote: "
                          + probe.stderr.strip()[-400:])
                return False
        self.fetch_url = used
        sym, heads = {}, {}
        for line in probe.stdout.splitlines():
            oid, _, ref = line.partition("\t")
            oid, ref = oid.strip(), ref.strip()
            if oid.startswith("ref:"):
                sym[ref] = oid.split(" ", 1)[1]
            elif ref.startswith("refs/heads/"):
                heads[ref] = oid
        self.heads = {ref[len("refs/heads/"):]: oid for ref, oid in heads.items()}
        dev = (sym.get("HEAD") or "")
        dev = dev[len("refs/heads/"):] if dev else None
        if dev not in self.heads:
            dev = "main" if "main" in self.heads else None
        if dev is None:
            self.stop("cannot identify the development branch on the remote")
            return False
        self.dev_branch = dev
        self.report["development_branch"] = dev
        r = self.git("fetch", "--no-tags", "--no-write-fetch-head", used,
                     f"+refs/heads/{dev}:{FETCHED_REF_NS}/{dev}")
        if r.returncode != 0:
            self.stop("cannot fetch the development branch "
                      f"{dev}: {r.stderr.strip()[-300:]}")
            return False
        # the tip is what the fetch wrote, not what ls-remote advertised
        # moments earlier: between the two the branch can have moved, and a
        # backport must never be measured against an advertisement
        tip = self.fetched_ref(dev)
        if tip is None:
            self.stop(f"the fetch of development branch {dev} left no usable "
                      "ref behind; refusing to work from the advertised tip")
            return False
        self.heads[dev] = tip
        self.dev_tip = tip
        return True

    def pick_remote(self):
        """The maintained remote, chosen, never configured.

        ``origin`` is a guess this engine does not make: a fork layout has the
        maintainer's fork there and the shared repository somewhere else, and
        publishing to the fork would publish work nobody sees.  So an explicit
        ``--remote``/``META_CX_REMOTE`` wins, then the remote whose URL is the
        canonical repository, then ``upstream``, then ``origin``; the first
        remote configured is the last resort.  Reading a URL is the only
        remote command ever run - the configuration is never touched."""
        urls = {}
        for name in (self.out("remote") or "").split():
            got = self.git("remote", "get-url", name)
            if got.returncode == 0 and got.stdout.strip():
                urls[name] = got.stdout.strip()
        if not urls:
            self.stop("no remote configured; cannot fetch maintained refs")
            return None, None
        name, reason = choose_remote(urls, getattr(self.args, "remote", None))
        if name is None:
            self.stop(f"{reason}; remotes are never added or changed by this "
                      "run")
            return None, None
        self.remote_reason = reason
        return name, urls[name]

    def resolve_source(self):
        src = self.args.source
        m = PR_SOURCE_RE.search(src)
        if m:
            return self._resolve_pr(src, next(g for g in m.groups() if g))
        sha = self.out("rev-parse", "--verify", f"{src}^{{commit}}")
        if sha is None:
            self.stop(f"cannot resolve source '{src}' to a commit")
            return False
        if self.git("merge-base", "--is-ancestor", sha,
                    self.dev_tip).returncode != 0:
            self.stop(f"source {sha[:10]} is not present on freshly fetched "
                      f"development branch {self.dev_branch}; backport only "
                      "changes that have actually landed on development")
            return False
        self.report["source"] = {
            "ref": src, "kind": "commit", "merged": True, "pr": None,
            "commits": [{"id": sha,
                         "subject": self.out("log", "-1", "--format=%s", sha)}],
            "development_tip": self.dev_tip,
        }
        return True

    def _resolve_pr(self, src, number):
        slug = repo_slug(self.origin_url)
        r = _run(["gh", "pr", "view", number, "--repo", slug, "--json",
                  "state,mergedAt,mergeCommit,commits,baseRefName,url"])
        if r.returncode != 0:
            self.stop(f"cannot resolve pull request #{number} via gh: "
                      + r.stderr.strip()[-300:])
            return False
        try:
            data = json.loads(r.stdout)
        except ValueError:
            self.stop(f"gh returned an unreadable answer for pull request "
                      f"#{number}")
            return False
        state = data.get("state")
        if state != "MERGED":
            self.stop(f"pull request #{number} is not merged "
                      f"(state {state}); only changes on development history "
                      "can be backported")
            return False

        head_oids = [c["oid"] for c in data.get("commits") or []
                     if c.get("oid")]
        entries = [c for c in data.get("commits") or [] if c.get("oid")]
        merge = (data.get("mergeCommit") or {}).get("oid")
        self.pr_head_fetched = self.fetch_pr_head(number)
        landed = None
        if self.in_history(merge):
            # what the pull request *landed* is what development holds, and
            # development decides: gh's head-commit list can lag behind a
            # force-push, so the landed history is measured, never trusted
            parents = self.parent_ids(merge)
            if len(parents) >= 2:
                landed = self.merge_landing(merge, parents)
            else:
                landed = self.chain_landing(merge, entries, number)
        elif head_oids and all(self.in_history(oid) for oid in head_oids):
            # a rebase or fast-forward merge leaves no merge commit behind:
            # then the head commits are the landed ones
            landed = {"commits": list(head_oids), "collapsed": []}
        ids = landed["commits"] if landed else []
        collapsed = landed["collapsed"] if landed else []
        if not ids:
            hint = ""
            if self.landing_unverifiable:
                absent = self.missing_reviewed(entries)
                missing = ", ".join(absent)
                hint = (" - what was reviewed cannot be read here: the cloned "
                        f"repository does not have reviewed commit"
                        f"{'s' if len(absent) > 1 else ''} "
                        f"{missing or 'none the forge listed'}"
                        + ("" if self.pr_head_fetched else
                           f", and fetching refs/pull/{number}/head did not "
                           "bring them")
                        + f"; fetch the pull request head (git fetch <remote> "
                          f"refs/pull/{number}/head:refs/tmp/pr-{number}) or "
                          "name one commit with --source <landed commit oid>")
            self.stop(f"cannot resolve the merged commits of pull request "
                      f"#{number} in freshly fetched development history"
                      f"{hint}")
            return False
        self.report["source"] = {
            "ref": f"#{number}", "kind": "pull", "merged": True,
            "pr": int(number), "url": data.get("url"),
            "merge_commit": merge, "collapsed": collapsed,
            "resolution": landed.get("resolution", "content"),
            "commits": [{"id": oid,
                         "subject": self.out("log", "-1", "--format=%s", oid)}
                        for oid in ids],
            "development_tip": self.dev_tip,
        }
        return True

    def fetch_pr_head(self, number):
        """Bring the reviewed commits into the object store if the forge keeps
        them somewhere fetchable (``refs/pull/<n>/head`` on GitHub).

        A clone that never saw the reviewed objects cannot compare what landed
        with what was reviewed, and would have to trust commit subjects.  This
        is best effort by design: never a fatal error, never a change to the
        user's remotes, and a forge without that ref simply leaves resolution
        to history as before.
        """
        for url in (self.origin_url, https_fallback_url(self.origin_url)):
            if url and self.git("fetch", "--no-tags", "--no-write-fetch-head",
                                url, f"+refs/pull/{number}/head:"
                                f"{FETCHED_REF_NS}/pr-{number}").returncode == 0:
                return True
        return False

    def missing_reviewed(self, entries):
        """The reviewed commits this clone cannot read, named by short oid."""
        return [entry["oid"][:10] for entry in entries
                if entry.get("oid") and self.git(
                    "cat-file", "-e",
                    f"{entry['oid']}^{{commit}}").returncode != 0]

    def in_history(self, oid):
        """Whether ``oid`` is on the freshly fetched development branch."""
        return bool(oid) and self.git(
            "merge-base", "--is-ancestor", oid, self.dev_tip).returncode == 0

    def subject(self, rev):
        """The subject line of ``rev``, or ``None`` when it is unreadable."""
        return self.out("log", "-1", "--format=%s", rev)

    def parent_ids(self, rev):
        """The parents of ``rev`` in order; empty for a root commit."""
        return (self.out("rev-list", "--parents", "-1", rev) or "").split()[1:]

    def merge_landing(self, merge, parents):
        """What a landed merge contributes, decided by applying the reviewed
        patch.

        The second parent's cumulative change is all of what was reviewed.
        Where applying it to the first parent reproduces the merge commit, the
        merge carried nothing of its own and the branch commits are the source;
        where it does not, the merge *contributed*, and then its net content
        lands as one commit whose provenance names the commits it collapses
        (round 5).  Replaying the branch commits and picking the merge on top of
        them would apply content the merge had already rejected when it kept a
        file whole from development.
        """
        branch = (self.out("log", "--reverse", "--no-merges", "--format=%H",
                           f"{merge}^1..{merge}") or "").split()
        carried = (len(parents) >= 2 and bool(branch)
                   and self.applies_exactly(f"{merge}^1", f"{merge}^1",
                                            f"{merge}^2", merge))
        if carried:
            return {"commits": branch, "collapsed": []}
        return {"commits": [merge], "collapsed": branch}

    def chain_landing(self, tip, entries, number):
        """The landed commits behind a single-parent development tip.

        ``N`` is the pull request's own commit count, and the ``N`` most
        recent commits ending at the landed tip have to be exactly this
        change: contiguous in first-parent history, and each one's subject
        equal to the subject of the commit it stands for.  Where the subjects
        say otherwise the landed segment is not this change, and the run stops
        - guessing a wider range would backport somebody else's development
        work (round 5).  A squash merge is the honest exception: ``N`` commits
        were reviewed and one landed, and its own content is what says so.
        """
        count = max(1, len(entries))
        recent = (self.out("rev-list", "--reverse", f"--max-count={count}",
                           tip) or "").split()
        contiguous = (self.out("rev-list", "--reverse", "-n", str(count), tip,
                               f"{tip}~{count}..") or "").split()
        if not recent or (count > 1 and contiguous != recent):
            return None
        if not all(self.in_history(oid) for oid in recent):
            return None
        for position, oid in enumerate(recent):
            if position >= len(entries):
                return None
            if self.subject(oid) != self.claimed_subject(entries[position]):
                return self.squash_landing(tip, entries)
        agrees = self.chain_matches_reviewed(recent, entries)
        if self.landing_unverifiable:
            return None
        if not agrees:
            # subjects lined up but the content did not: this is one landed
            # commit of several reviewed ones, not a rebased chain, and taking
            # the chain would backport the neighbouring development commit
            return self.squash_landing(tip, entries)
        return {"commits": recent, "collapsed": [], "resolution": agrees}

    def chain_matches_reviewed(self, recent, entries):
        """Whether the landed chain carries exactly what was reviewed.

        Subject agreement alone is weak: a squash merge of a two-commit pull
        request sits directly on top of unrelated development work, and a
        neighbouring commit with a matching subject would join the set.  So the
        reviewed patch has to reproduce the chain's tree by ``applies_exactly``.
        Where the reviewed objects are not in this clone at all the chain stands
        on its subjects for a single reviewed commit, and for more than one the
        run stops rather than guess - see ``landing_unverifiable``.
        """
        oids = [entry["oid"] for entry in entries if entry.get("oid")]
        if not oids:
            return None
        # one landed commit for one reviewed commit is a nameable pair on its
        # own; where several reviewed commits would map onto a chain of
        # development commits, subjects alone cannot tell the change apart from
        # the unrelated work it landed next to, so the run stops instead
        if len(oids) > 1:
            if not all(self.git("cat-file", "-e",
                                f"{oid}^{{commit}}").returncode == 0
                       for oid in oids):
                self.landing_unverifiable = True
                return None
            if self.git("rev-parse", "--verify", "--quiet",
                        f"{oids[0]}^").returncode != 0:
                self.landing_unverifiable = True
                return None
        elif not all(self.git("cat-file", "-e",
                              f"{oid}^{{commit}}").returncode == 0
                     for oid in oids):
            return "subjects (reviewed objects not in this clone)"
        base = f"{oids[0]}^"
        if self.git("rev-parse", "--verify", "--quiet", base).returncode != 0:
            return "subjects (reviewed base commit not in this clone)"
        if self.applies_exactly(f"{recent[0]}^", base, oids[-1], recent[-1]):
            return "content"
        return None

    def claimed_subject(self, entry):
        """The subject of the commit the pull request names: read off the
        commit when it is present, since that is the fact the answer only
        paraphrases, and from ``gh``'s headline when it is not."""
        return (self.subject(entry.get("oid"))
                or (entry.get("messageHeadline") or "").strip() or None)

    def squash_landing(self, tip, entries):
        """Whether one landed commit carries the whole reviewed change.

        Content decides: every path the landed commit changed holds what the
        reviewed branch's last commit holds, and the reviewed change brought
        nothing beyond those paths.  A landed set this engine cannot name this
        way is reported, never widened by guesswork.
        """
        oids = [entry["oid"] for entry in entries]
        if not oids or not all(
                self.git("cat-file", "-e", f"{oid}^{{commit}}").returncode == 0
                for oid in oids):
            return None
        base = f"{oids[0]}^"
        if self.git("rev-parse", "--verify", "--quiet", base).returncode != 0:
            return None
        if not self.applies_exactly(f"{tip}^", base, oids[-1], tip):
            return None
        return {"commits": [tip], "collapsed": oids}

    def select_targets(self):
        text, table_status = self._fetch_table()
        if table_status != "ok":
            self.report["release_table"] = {
                "source": self.args.release_table, "status": table_status,
                "series": []}
            self.stop("the current Yocto release table is "
                      f"{table_status}; refusing to fall back to a stale "
                      "branch list")
            return False
        series = parse_release_table(text)
        if not series:
            self.report["release_table"] = {
                "source": self.args.release_table, "status": "unparseable",
                "series": []}
            self.stop("the current Yocto release table is uninterpretable; "
                      "refusing to guess supported releases")
            return False
        self.report["release_table"] = {
            "source": self.args.release_table, "status": "ok", "series": [
                {"release": r["release"], "codename": r["codename"],
                 "series": r["series"], "status": r["status"],
                 "role": r["role"]} for r in series]}
        wanted = [w.lower() for w in self.args.target]
        incl_eol = {w.lower() for w in self.args.include_eol}
        decisions = self.decisions
        matched = set()
        for row in series:
            name = row["release"]
            if row["role"] == "development":
                # Active Development is the source branch, never a target of
                # its own; naming it explicitly is answered, not forgotten.
                matched.add(name)
                if name in wanted:
                    self.report["excluded"].append(
                        {"release": name,
                         "reason": "active development is the source branch "
                                   f"({self.dev_branch}); changes reach it "
                                   "directly, only released series are "
                                   "backport targets"})
                continue
            matched.add(name)
            if row["role"] == "supported":
                if wanted and name not in wanted:
                    self.report["excluded"].append(
                        {"release": name,
                         "reason": "not among the releases requested with "
                                   "--target"})
                    continue
                self.new_target(name, row["series"], row["status"],
                                decisions.get(name, "backport"))
            elif row["role"] == "end-of-life":
                if name in incl_eol:
                    self.new_target(name, row["series"], row["status"],
                                    decisions.get(name, "backport"))
                elif name in wanted:
                    self.report["excluded"].append(
                        {"release": name,
                         "reason": "end-of-life; request it explicitly with "
                                   f"--include-eol {name}"})
                else:
                    self.report["excluded"].append(
                        {"release": name,
                         "reason": "end-of-life, not requested"})
        # one release is one target however often it was named: `--target x
        # --include-eol x` must not schedule the same publication twice
        pending = [name for name in dict.fromkeys(
            wanted + [w.lower() for w in self.args.include_eol])
            if name not in matched and not any(
                t["release"] == name for t in self.report["targets"])]
        previous = {}
        if pending:
            previous = {row["release"]: row
                        for row in parse_previous_releases(text)}
        for name in pending:
            row = previous.get(name)
            if row is not None and row["role"] == "end-of-life":
                # the current section decides what is supported; a name from
                # the page's other sections is only ever an end-of-life
                # series, reported with its real status, never as supported
                if name in incl_eol:
                    self.new_target(name, row["series"], row["status"],
                                    decisions.get(name, "backport"))
                elif name in wanted:
                    self.report["excluded"].append(
                        {"release": name,
                         "reason": "end-of-life; request it explicitly with "
                                   f"--include-eol {name}"})
                else:
                    self.report["excluded"].append(
                        {"release": name, "reason": "end-of-life, not "
                                                    "requested"})
            else:
                self.add_missing(name, "no such release in the current Yocto "
                                       "release table")
        return True

    def _fetch_table(self):
        ref = self.args.release_table
        if "://" in ref and not ref.startswith("file://"):
            try:
                req = urllib.request.Request(
                    ref, headers={"User-Agent": "meta-cyclonedx-backport"})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    return resp.read().decode("utf-8", "replace"), "ok"
            except (urllib.error.URLError, OSError, ValueError):
                return None, "unavailable"
        path = (Path(urllib.request.url2pathname(ref[len("file://"):]))
                if ref.startswith("file://") else Path(ref))
        try:
            return path.read_text(encoding="utf-8", errors="replace"), "ok"
        except OSError:
            return None, "unavailable"

    def prepare(self):
        work = [t for t in self.report["targets"]]
        source = self.report["source"]
        short = source["commits"][0]["id"][:7]
        self.report["dependencies"] = {
            "requirements": self.requirements(source["commits"]),
            "facts": {"source": self.facts["source"],
                      "status": self.facts["status"]},
            "coverage": {},
        }
        self.plan_prerequisite(work, source["commits"], short)
        if self.stopped:
            return False
        for target in work:
            release = target["release"]
            gap = self.dependency_gap(target, source["commits"])
            tip = self.fetched_tip(target, release,
                                   mark=target["decision"] != "skip")
            if tip is None:
                continue
            if self.check_equivalence(target, release, tip,
                                      source["commits"]):
                continue
            # a shared prerequisite holds a release back whatever else its
            # decision says: skipping the feature still needs the shared
            # renderer, so a skipped release may not publish past it either
            if self.prerequisite_blocks(target):
                self.pause_for_prerequisite(target, source["commits"], tip)
                continue
            if target["decision"] == "skip":
                if gap:
                    self.prepare_skip(target, gap, source["commits"], short)
                else:
                    target["outcome"] = "skipped"
                    target["reason"] = ("skipped by explicit decision; nothing "
                                        "was created for this release")
                continue
            if gap and release not in self.decisions:
                self.await_decision(target, gap)
                continue
            if gap and not self.adaptations.get(release):
                self.adaptation_missing(target, gap)
                continue
            if self.adaptation_unrequested(target, gap):
                continue
            if self.adaptation_edits_renderer(target):
                continue
            if self.renderer_scope_blocked(target, tip, source["commits"]):
                continue
            worktree, reused = self.open_worktree(target, release, short, tip,
                                                  source["commits"], gap)
            if worktree is None:
                continue
            if reused:
                # The run record says this branch *is* the prepared work of
                # this source and release, so it is continued, never rebuilt
                # and never picked onto again: that is what lets verify and
                # publish follow prepare and a paused release resume, and what
                # refuses a branch that merely looks like the work.
                target["commit"] = self.out("rev-parse", "HEAD",
                                            cwd=worktree)
                if not self.complete_renderer_parity(target, worktree, tip,
                                                     source["commits"]):
                    continue
                if not self.recheck_prepared(target, gap):
                    continue
            else:
                conflict = None
                for commit in source["commits"]:
                    conflict = self.pick_source(target, worktree, commit)
                    if conflict:
                        break
                if conflict:
                    target["outcome"] = "blocked"
                    target["reason"] = (f"cherry-pick of {conflict} hit a "
                                        "conflict; the straightforward path "
                                        "stops here so a human can resolve it")
                    self.mark(f"conflict while backporting to {release}")
                    continue
                if self.picks_all_empty(target, source["commits"]):
                    continue
                if not self.complete_renderer_parity(target, worktree, tip,
                                                     source["commits"]):
                    continue
                target["commit"] = self.out("rev-parse", "HEAD",
                                            cwd=worktree)
                if self.adaptations.get(release) and not self.apply_adaptation(
                        target, gap, source["commits"], worktree):
                    continue
            if target.get("reused"):
                # the picks were not replayed, so this run cannot recompute
                # which source commits were redundant; the record knows, and
                # rewriting it from an empty slate would make a later phase
                # demand provenance for commits that were never picks
                prior = self.read_run_record(short, release) or {}
                target["already_applied"] = list(prior.get("already_applied",
                                                           []))
            self.record_run(target, short, source["commits"], tip, gap)
            target["outcome"] = "prepared"
        return True

    def fetched_tip(self, target, release, mark=True):
        """The freshly fetched release tip, or ``None`` with the reason for its
        absence recorded.  A release branch is never created here; ``mark`` is
        false for a release the user skipped, where a missing branch is a fact
        to report but not a reason to call the whole run incomplete."""
        if release not in self.heads:
            reason = ("the release table lists this series but the maintained "
                      "remote has no branch for it; it will not be created")
            self.add_missing(release, "no such branch on the maintained remote")
            target["outcome"] = "missing-branch" if mark else "skipped"
            target["reason"] = reason if mark else ("skipped by explicit "
                                                    "decision; " + reason)
            if mark:
                target["decision"] = "missing-branch"
                self.mark(f"release branch {release} is missing on the "
                          "maintained remote")
            return None
        r = self.git("fetch", "--no-tags", "--no-write-fetch-head",
                     self.fetch_url,
                     f"+refs/heads/{release}:{FETCHED_REF_NS}/{release}")
        tip = self.fetched_ref(release) if r.returncode == 0 else None
        if tip is None:
            reason = (
                "the fetch of the release branch wrote no usable ref; the "
                "advertised tip is not a substitute" if r.returncode == 0 else
                "the release branch exists on the remote but could not be "
                "fetched: " + r.stderr.strip()[-200:])
            self.add_missing(release, reason)
            target["outcome"] = "missing-branch" if mark else "skipped"
            target["reason"] = reason if mark else ("skipped by explicit "
                                                    "decision; " + reason)
            if mark:
                self.mark(f"cannot fetch release branch {release}")
            return None
        # the fetched ref, never the ls-remote advertisement probe read
        # earlier: a branch that moved in between must not be backported from
        # or measured against the stale oid
        self.heads[release] = tip
        return tip

    def open_worktree(self, target, release, short, tip, commits=(), gap=()):
        """Isolated worktree and branch for ``release``: cut from the fetched
        release tip, or the branch this run's earlier invocation *recorded* as
        its prepared work re-attached.  Returns ``(worktree, reused)``, or
        ``(None, False)`` with the reason recorded when taking one would touch
        other work."""
        branch = f"backport/{short}-{release}"
        worktree = self.repo / WORKTREES_DIRNAME / f"{short}-{release}"
        target["branch"] = branch
        prepared = self.out("rev-parse", "--verify", "--quiet",
                            f"refs/heads/{branch}^{{commit}}")
        if prepared is not None:
            reason = self.reuse_refused(target, short, prepared, tip, commits,
                                        gap)
            if reason is None:
                return self.reattach_worktree(target, branch, worktree,
                                             prepared)
            target["outcome"] = "blocked"
            target["reason"] = reason
            self.mark(f"branch {branch} is not this run's recorded work")
            return None, False
        if worktree.exists():
            target["outcome"] = "blocked"
            target["reason"] = (f"worktree path {worktree} already exists; "
                                "refusing to touch existing work")
            self.mark(f"worktree path for {release} already exists")
            return None, False
        worktree.parent.mkdir(parents=True, exist_ok=True)
        r = self.git("worktree", "add", "-q", "-b", branch, str(worktree), tip)
        if r.returncode != 0:
            target["outcome"] = "blocked"
            target["reason"] = ("could not create worktree from the fetched "
                                "tip: " + r.stderr.strip()[-300:])
            self.mark(f"cannot create worktree for {release}")
            return None, False
        target["worktree"] = str(worktree)
        return worktree, False

    def stamp_provenance(self, target, worktree, commit):
        """Record this run's provenance on a freshly cherry-picked commit.

        ``git cherry-pick -x`` already names the source commit, so what is
        still missing is the pull request the change was reviewed in, and a
        semantic-version trailer that says what the *source* did rather than
        stamping every commit ``patch``: a source that adds a file adds
        capability, and a backport must not silently call that a fix."""
        body = self.out("log", "-1", "--format=%B", cwd=worktree)
        if body is None:
            target["outcome"] = "blocked"
            target["reason"] = ("the cherry-picked commit could not be read "
                                "back; nothing was published for this release")
            self.mark(f"cannot read the picked commit for {target['release']}")
            return False
        trailer, derivation = self.semver_trailer(commit)
        args = ["commit", "--amend", "--no-edit", "--no-gpg-sign"]
        record = {"source": commit["id"], "semver": trailer,
                  "semver-derivation": derivation, "pull-request": None}
        url = (self.report["source"] or {}).get("url")
        if url and "Backport-of:" not in body:
            args += ["--trailer", f"Backport-of: {url}"]
            record["pull-request"] = url
        if not SEMVER_TRAILER_RE.search(body):
            args += ["--trailer", f"+semver: {trailer}"]
        source = self.report["source"] or {}
        collapsed = source.get("collapsed") or []
        if collapsed and commit["id"] == source["commits"][-1]["id"]:
            # one landed commit stands for the reviewed ones here (a squash, or
            # the net content of a contributing merge): the commits it collapses
            # are named, so none of the change is unaccounted for
            args += [item for oid in collapsed
                     for item in ("--trailer", f"Collapsed-commit: {oid}")]
            record["collapsed-commits"] = list(collapsed)
        amended = self.git(*args, cwd=worktree)
        if amended.returncode != 0:
            target["outcome"] = "blocked"
            target["reason"] = ("the provenance could not be recorded on the "
                                "cherry-picked commit: "
                                + amended.stderr.strip()[-300:])
            self.mark(f"cannot record provenance for {target['release']}")
            return False
        target.setdefault("provenance", []).append(
            dict(record, commit=self.out("rev-parse", "HEAD", cwd=worktree)))
        return True

    def semver_trailer(self, commit):
        """The ``+semver:`` value for one source commit and how it was chosen:
        mirrored from the source, or derived from what it does to the tree."""
        source_body = self.out("log", "-1", "--format=%B", commit["id"]) or ""
        found = SEMVER_TRAILER_RE.search(source_body)
        if found:
            value = (source_body[found.start():]
                     .partition(":")[2].strip().split("\n")[0].strip()
                     or "patch")
            return value, "mirrored from the source commit's own trailer"
        added = self.git("diff-tree", "--no-commit-id", "-r",
                         "--diff-filter=A", "--name-only", commit["id"])
        if added.returncode == 0 and added.stdout.strip():
            return ("feature",
                    "derived: the source adds files this release does not "
                    "have, which is new capability, not a fix")
        return ("patch",
                "derived: the source only edits files this release already "
                "has, and carries no trailer of its own")

    def patch_id_of_file(self, patch):
        """The stable patch id of a patch file, or ``None`` when there is no
        patch or it cannot be read - the identity a recorded adaptation
        carries, so a rerun can tell whether it declares the same one."""
        if not patch:
            return None
        try:
            text = Path(patch).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        if not text.strip():
            return None
        got = self.git("patch-id", "--stable", stdin=text)
        if got.returncode != 0:
            return None
        return (got.stdout.split() or [None])[0]

    def pick_source(self, target, worktree, commit):
        """Land one source commit on the prepared worktree; ``None`` when it
        landed, the short id of the commit when it cannot.

        A merge commit needs its first parent spelled out, and a commit whose
        content is already here picks *empty*: nothing is left to apply and
        nothing is left to resolve, so it counts as already-applied, not as a
        conflict an empty patch cannot describe."""
        args = ["cherry-pick", "-x"]
        parents = (self.out("rev-list", "--parents", "-1", commit["id"])
                   or "").split()
        if len(parents) >= 3:
            args += ["-m", "1"]
        pick = self.git(*args, commit["id"], cwd=worktree)
        if pick.returncode != 0:
            output = (pick.stdout + pick.stderr).lower()
            dirty = self.git("status", "--porcelain", cwd=worktree)
            if (any(marker in output for marker in
                    ("now empty", "there are no changes"))
                    and (dirty.returncode != 0 or not dirty.stdout.strip())):
                # the change (or its removal) is already in the branch; the
                # empty pick is dismissed and the run continues
                if self.git("cherry-pick", "--skip",
                            cwd=worktree).returncode != 0:
                    self.git("cherry-pick", "--abort", cwd=worktree)
                if commit["id"] not in target["already_applied"]:
                    target["already_applied"].append(commit["id"])
                return None
            self.git("cherry-pick", "--abort", cwd=worktree)
            return commit["id"][:10]
        if not self.stamp_provenance(target, worktree, commit):
            return commit["id"][:10]
        return None

    def picks_all_empty(self, target, commits):
        """Whether every source commit picked empty on this branch: the
        release already holds the change in a form neither ``git cherry``
        nor the content comparison could prove, which is equivalence
        evidence, not prepared work.  Publishing a branch whose content
        equals the release tip would be the duplicate an empty pick names;
        picks that only partly came back empty stay out of the branch and
        are reported in ``already_applied``."""
        empty = set(target["already_applied"])
        if not commits or not all(commit["id"] in empty for commit in commits):
            return False
        release = target["release"]
        if not target.get("reused"):
            # nothing was prepared; the branch and worktree this run cut
            # minutes ago go away again - work of ours, discarded whole
            if target["worktree"]:
                self.git("worktree", "remove", "--force", target["worktree"])
            if target["branch"]:
                self.git("branch", "-D", target["branch"])
        target["worktree"] = None
        target["equivalence"] = {
            "checked": True, "equivalent": True,
            "evidence": ("evidence: the cherry-pick of every source commit "
                         f"came back empty on {release}: "
                         + ", ".join(commit["id"][:10]
                                     for commit in commits)
                         + " - the change (or its removal) is already "
                           "applied")}
        target["decision"] = "already-backported"
        target["outcome"] = "already-backported"
        target["reason"] = (
            f"{release} already contains this change; the cherry-pick came "
            "back empty for every source commit, so no branch or duplicate "
            "commit was created")
        self.mark(f"{release} already contains this change")
        return True

    def is_renderer_sync_commit(self, oid):
        """Whether ``oid`` changed nothing but the shared renderer and carries
        exactly the development bytes: the content of the sync commit
        ``sync_shared_renderer`` makes, decided by content, never subject."""
        listing = self.git("diff-tree", "-r", "--no-commit-id",
                           "--name-only", oid)
        if listing.returncode != 0:
            return False
        paths = [line for line in listing.stdout.splitlines() if line]
        here = self.blob(oid, RENDERER_PATH)
        return (paths == [RENDERER_PATH] and here is not None
                and here == self.blob(self.dev_tip, RENDERER_PATH))

    def run_record_path(self, short, release):
        """``.backport/run-<short-source>-<release>.json``: the record a run
        leaves for one target it prepared.  The directory is gitignored, and
        the file is the only thing that can make a branch this run's work."""
        return self.repo / WORKTREES_DIRNAME / f"run-{short}-{release}.json"

    def record_run(self, target, short, commits, tip, gap):
        """Record what this run prepared for ``target``.

        Every field is state this run caused, never something read back out of
        history, because the next invocation compares all of it before it
        continues the branch.  A run that dies halfway through a two-commit
        backport therefore leaves a branch it never recorded, and the next run
        refuses that branch instead of finishing the work and publishing half
        a change (round 5).
        """
        record = {
            "source": [commit["id"] for commit in commits],
            # a pick that came out empty left nothing on the branch, so only
            # `applied` can be demanded of its provenance later (round 6)
            "applied": [commit["id"] for commit in commits
                        if commit["id"] not in target["already_applied"]],
            "already_applied": list(target["already_applied"]),
            "pr": (self.report["source"] or {}).get("pr"),
            "release": target["release"],
            "base_tip": tip,
            "decision": target["decision"],
            "adaptation_patch_id": self.patch_id_of_file(
                self.adaptations.get(target["release"])),
            "branch": target["branch"],
            "commit": target["commit"],
            "facts_source": self.facts["source"],
            "gap_releases": [target["release"]] if gap else [],
        }
        path = self.run_record_path(short, target["release"])
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(record, indent=2) + "\n",
                            encoding="utf-8")
        except OSError as exc:
            self.mark(f"the run record for {target['branch']} could not be "
                      f"written: {exc.strerror or exc}")
            return None
        target["record"] = str(path)
        return record

    def read_run_record(self, short, release):
        """The record for ``release``, or ``None`` when there is none."""
        try:
            record = json.loads(self.run_record_path(
                short, release).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return record if isinstance(record, dict) else None

    def reuse_refused(self, target, short, revision, tip, commits, gap):
        """Why ``revision`` may not be continued as this run's work, or ``None``
        when every recorded field says it may.

        Nothing here reads commit subjects, patch contents or ancestry: the
        record has to match this invocation in every field - the source oids,
        the release, the tip fetched now, the decision, the adaptation patch
        (``null`` on both sides when neither), and the branch tip equal to the
        recorded commit - and the branch still has to carry the cherry-pick
        provenance lines the run stamped.  A missing record or any mismatch is
        not this run's work, and work that is not this run's is refused, never
        published and never overwritten.
        """
        record = self.read_run_record(short, target["release"])
        release = target["release"]
        if (record and target["decision"] != "skip"
                and record.get("adaptation_patch_id")
                and (gap or record.get("gap_releases"))
                and self.facts["releases"].get(release) is None):
            # An adaptation exists because a declared dependency gap needed
            # it; without this run's facts neither the gap nor the adaptation
            # can be checked again, and dropping the flag must not read as
            # permission to publish (round 5).
            return (f"{release}: the branch carries a release-specific "
                    "adaptation for an upstream dependency gap, but no layer "
                    "facts were supplied on the rerun (the run that prepared "
                    f"it read {record.get('facts_source')}), so neither the "
                    "gap nor the adaptation can be re-verified: facts not "
                    f"supplied on the rerun; nothing will be published for "
                    f"{release}")
        if record is not None and self.record_matches(record, target, revision,
                                                      tip, commits):
            return None
        return (f"local branch {target['branch']} already exists and is not "
                f"this run's prepared work for {release}: the run record "
                f"{self.run_record_path(short, release)} is missing, or its "
                "source, release, fetched tip, decision, adaptation or "
                "prepared commit does not match this invocation; refusing to "
                "publish work this run did not prepare, and refusing to "
                "overwrite it")

    def record_matches(self, record, target, revision, tip, commits):
        """Whether every field of ``record`` says this invocation's work."""
        return (record.get("source") == [commit["id"] for commit in commits]
                and record.get("release") == target["release"]
                and record.get("branch") == target["branch"]
                and record.get("base_tip") == tip
                and record.get("decision") == target["decision"]
                and record.get("commit") == revision
                and record.get("adaptation_patch_id") == self.patch_id_of_file(
                    self.adaptations.get(target["release"]))
                and self.carries_provenance(target, tip, revision, record))

    def carries_provenance(self, target, base, revision, record):
        """Belt and braces: the picks the record says landed are still in the
        commits between the base and the tip, each stated by its own
        cherry-pick line.  A ``skip`` branch carries no picks at all - staying
        unexposed is exactly what its record says - and a commit whose content
        was already on the release was never a pick to begin with, so it is
        asked of nothing."""
        if target["decision"] == "skip":
            return True
        if self.git("merge-base", "--is-ancestor", base,
                    revision).returncode != 0:
            return False
        landed = record.get("applied")
        if landed is None:
            landed = record.get("source", [])
        if not landed:
            return True
        log = self.git("log", "--format=%B%x1e", f"{base}..{revision}")
        if log.returncode != 0:
            return False
        bodies = log.stdout.split("\x1e")
        return all(any(f"(cherry picked from commit {oid})" in body
                       for body in bodies) for oid in landed)

    def reattach_worktree(self, target, branch, worktree, revision):
        """Reuse the prepared branch and its worktree instead of rebuilding
        them; the work is this run's own kind, so continuing is not a
        collision - but a worktree that is not exactly that branch, or that
        holds uncommitted changes, is someone's work in progress."""
        target["reused"] = True
        target["worktree"] = str(worktree)
        if not worktree.exists():
            worktree.parent.mkdir(parents=True, exist_ok=True)
            added = self.git("worktree", "add", "-q", str(worktree), branch)
            if added.returncode != 0:
                target["outcome"] = "blocked"
                target["reason"] = (
                    f"the prepared branch {branch} could not be attached to "
                    f"a worktree again: " + added.stderr.strip()[-300:])
                self.mark(f"cannot reopen the worktree for {target['release']}")
                return None, True
            return worktree, True
        here = self.out("rev-parse", "HEAD", cwd=worktree)
        # OID equality is not identity: a worktree checked out on *another*
        # branch at the same commit is someone else's work in progress, and
        # committing onto it would land this run's work on their branch
        checked_out = self.out("symbolic-ref", "--quiet", "--short", "HEAD",
                               cwd=worktree)
        dirty = self.git("status", "--porcelain", cwd=worktree)
        if (checked_out != branch or here != revision
                or (dirty.returncode == 0 and dirty.stdout.strip())):
            target["outcome"] = "blocked"
            target["reason"] = (
                f"the worktree {worktree} exists but is not the clean checkout "
                f"of {branch}; refusing to touch existing work")
            self.mark(f"worktree path for {target['release']} is not the "
                      "prepared work")
            return None, True
        return worktree, True

    # --- dependency assessment ------------------------------------------------

    def load_facts(self):
        """Read the caller-declared upstream availability (the probe seam);
        nothing about another layer is ever guessed or remembered."""
        ref = getattr(self.args, "layer_facts", None)
        if not ref:
            return True
        try:
            text = Path(ref).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self.stop(f"cannot read the layer facts file {ref}: "
                      f"{exc.strerror or exc}")
            return False
        try:
            releases = normalise_layer_facts(json.loads(text))
        except (ValueError, TypeError) as exc:
            self.stop(f"the layer facts file {ref} is unusable: {exc}")
            return False
        self.facts = {"status": "ok", "source": str(Path(ref).resolve()),
                      "releases": releases}
        return True

    def requirements(self, commits):
        """Names the change references that this repository does not provide:
        the third-party/upstream-layer dependencies to assess per release.
        Computed once per run from the lines the source commits add, so every
        target is measured against the same evidence."""
        if self._requirements is None:
            names = []
            for commit in commits:
                diff = self.source_diff(commit, "-U0", "--no-color")
                if diff.returncode != 0:
                    continue
                for line in diff.stdout.splitlines():
                    if not line.startswith("+") or line.startswith("+++"):
                        continue
                    for name in referenced_names(line[1:]):
                        if name not in names:
                            names.append(name)
            self._requirements = [
                name for name in names
                if name not in BUILTIN_VARS
                and not self.provided_in(self.dev_tip, name)]
        return self._requirements

    def provided_in(self, rev, name):
        """Whether this repository itself provides ``name`` (a file, a class it
        ships, or a setting/definition it contains)."""
        if not rev:
            return False
        return (self.blob(rev, name) is not None
                or self.blob(rev, f"classes/{name}.bbclass") is not None
                or bool(self.out("grep", "-l", "-E",
                                 definition_pattern(name), rev)))

    def references(self, name, revs, paths):
        """``path:line`` evidence for where the revisions mention ``name``."""
        if isinstance(revs, str):
            revs = [revs]
        hits = []
        for rev in revs:
            args = ["grep", "-n", "-E", referenced_pattern(name), rev]
            if paths:
                args += ["--", *paths]
            r = self.git(*args)
            for line in r.stdout.splitlines() if r.returncode == 0 else []:
                rest = (line[len(rev) + 1:]
                        if line.startswith(f"{rev}:") else line)
                path, sep, rest = rest.partition(":")
                lineno = rest.split(":", 1)[0]
                if sep and lineno.isdigit() and len(hits) < 4:
                    hits.append(f"{path}:{lineno}")
        return hits

    def dependency_gap(self, target, commits):
        """The upstream dependencies of this change that ``target`` cannot rely
        on - assessed for this release alone, from the declared facts."""
        requirements = self.requirements(commits)
        coverage = self.report["dependencies"]["coverage"]
        entry = self.facts["releases"].get(target["release"])
        if entry is None:
            coverage[target["release"]] = (
                "no facts declared for this release; upstream availability was "
                "assumed to be unchanged, never verified")
            return []
        gap = [dict(item, revisions=entry["revisions"])
               for item in entry["missing"]
               if item["name"] in requirements]
        coverage[target["release"]] = (
            "declared upstream gaps this change relies on" if gap else
            "declared upstream gaps, none of them used by this change")
        return gap

    def fill_assessment(self, target, gap, commits):
        """Cost, risk and a recommendation, built only from the evidence in the
        facts file and in the change itself."""
        release = target["release"]
        paths = self.touched_paths(commits) or []
        renderer_touched = RENDERER_PATH in paths
        missing = [{"name": item["name"],
                    "provided-by": (item["provided_by"]
                                    or "an upstream layer this repository does "
                                       "not carry"),
                    "layer-revisions": item["revisions"],
                    "referenced-in": self.references(
                        item["name"], commits[-1]["id"], paths),
                    "fallback": item["fallback"],
                    "note": item["note"]} for item in gap]
        names = ", ".join(item["name"] for item in missing)
        used_in = sorted({hit.split(":")[0] for item in missing
                          for hit in item["referenced-in"]}) or paths
        diverging = self.divergent_paths(release, paths) or paths
        assessment = {
            "obstacle": "; ".join(
                f"{item['name']} is not provided on {release} (upstream: "
                f"{item['provided-by']}) but this change uses it at "
                f"{', '.join(item['referenced-in']) or ', '.join(used_in)}"
                for item in missing),
            "missing": missing,
            "requires": self.requirements(commits),
            "facts": self.facts["source"],
            "effort": ("high" if renderer_touched else
                       "low" if all(item["fallback"] for item in missing)
                       else "medium"),
            "changes": [
                f"{release}: give {names} a release-local fallback where this "
                f"change touches {', '.join(used_in)}",
                f"{release}: keep the release defaults and adapter behaviour "
                f"in {', '.join(diverging)} as they are (ADR-0013)",
                f"{release}: no release-only renderer edit; "
                f"{RENDERER_PATH} stays byte-identical with development "
                "(ADR-0014), unused renderer code is acceptable",
            ],
            "tests": [
                f"run the repository checks in the adapted branch "
                f"({self.args.check_command})",
                f"verify the feature stays inert on {release} while {names} is "
                "unset and behaves as on development when it is provided",
                f"yocto-acceptance-build: not-run - {YOCTO_ACCEPTANCE_REASON}",
            ],
            "risks": [
                f"a release-local fallback for {names} drifts from development "
                "behaviour and needs re-checking on every later backport",
                f"the feature can look available yet do nothing on {release} "
                "if the fallback leaves the dependency unset",
            ],
            "burden": (f"every later change touching {', '.join(used_in)} "
                       f"needs the {release} fallback for {names} re-checked; "
                       "the guard lives until the series is end-of-life"),
            "recommendation": "skip",
        }
        if renderer_touched:
            assessment["changes"].append(
                f"{release}: this change also edits {RENDERER_PATH}; parity "
                "has to come from development, so a shared prerequisite may "
                "be needed before the release-specific work")
            assessment["risks"].append(
                "pulling shared renderer work into a release-specific "
                "backport widens the release scope (ADR-0014)")
        assessment["recommendation"] = ("backport" if assessment["effort"]
                                        == "low" else "skip")
        target["assessment"] = assessment
        return assessment

    def divergent_paths(self, release, paths):
        """Touched paths that exist on both sides with different content: the
        release-local configuration a backport must not rewrite (ADR-0013).
        A path a branch does not have yet is new content, not release-local."""
        tip = self.heads.get(release)
        diverging = []
        for path in paths:
            on_release = self.blob(tip, path) if tip else None
            on_dev = self.blob(self.dev_tip, path)
            if (on_release is not None and on_dev is not None
                    and on_release != on_dev):
                diverging.append(path)
        return diverging

    def applies_exactly(self, base, patch_from, patch_to, result):
        """Whether applying the change ``patch_from..patch_to`` to ``base``
        produces exactly ``result``.

        This is git's own answer to "is this history the same change": the
        patch - binary payloads included, and stripped of everything a
        maintainer's ``git config`` can put into it - is applied to a temporary
        index seeded with ``base``, and the tree that comes out is compared with
        the tree of ``result``.  A change replayed by a rebase onto other work in
        the same file passes, because the patch still applies; a different change
        to the same file fails, including one to a binary file, which no
        comparison of rendered diffs could see.  Nothing here reads blob ids or
        line numbers out of diff text: either the patch reproduces the result or
        it does not.
        """
        # a patch is machine input, not the output of ``git diff`` on a
        # terminal: colour, an external diff driver, a textconv filter, a
        # relative prefix or a missing one would all change the bytes that
        # ``git apply`` receives without changing the change
        patch = self.git("diff", "--binary", "--find-renames", "--no-color",
                         "--no-ext-diff", "--no-textconv", "--no-relative",
                         "--src-prefix=a/", "--dst-prefix=b/",
                         patch_from, patch_to, binary=True)
        if patch.returncode != 0:
            return False
        handle, index = tempfile.mkstemp(prefix="backport-index-")
        os.close(handle)
        os.unlink(index)  # git creates the index file itself
        env = {"GIT_INDEX_FILE": index}
        try:
            if self.git("read-tree", base, env=env).returncode != 0:
                return False
            if self.git("apply", "--cached", "--3way", "--binary", "-p1",
                        "--whitespace=nowarn", stdin=patch.stdout, env=env,
                        binary=True).returncode != 0:
                return False
            tree = self.out("write-tree", env=env)
        finally:
            if os.path.exists(index):
                os.unlink(index)
        expected = self.out("rev-parse", "--verify", "--quiet",
                            f"{result}^{{tree}}")
        return bool(tree) and bool(expected) and tree == expected

    def changed_paths(self, from_rev, to_rev):
        """Paths the prepared branch changed relative to the release tip."""
        r = self.git("diff", "--name-only", from_rev, to_rev)
        return [line for line in r.stdout.splitlines() if line] \
            if r.returncode == 0 else []

    # --- shared renderer parity (ADR-0014) ---------------------------------

    def renderer_commits(self, tip, commits):
        """The development-only commits that changed the shared renderer
        between the fetched release tip and the fetched development tip.

        Byte identity with development can only be reached by taking the
        renderer from development, which brings every one of these commits
        along: they are additional scope the requested change does not cover,
        so the report names them instead of importing them quietly.  The
        commits of the requested change itself are not extra scope.
        """
        dev = self.blob(self.dev_tip, RENDERER_PATH)
        if dev is None or not tip or tip == self.dev_tip:
            return []
        source_ids = {commit["id"] for commit in commits}
        log = self.git("log", "--reverse", "--format=%H%x00%s",
                       f"{tip}..{self.dev_tip}", "--", RENDERER_PATH)
        found = []
        for line in log.stdout.splitlines() if log.returncode == 0 else []:
            oid, _, subject = line.partition("\0")
            # Round 5: this list is reporting, never a verdict.  Whether the
            # branch may be published is decided by the renderer blob, so no
            # commit here is ever asked whether its own patch "is already on"
            # the branch - that shortcut read a reverted sync as parity.
            if oid and oid not in source_ids:
                found.append({"id": oid, "subject": subject.strip()})
        return found

    def renderer_sync_state(self, target, tip, commits):
        """Record what ``target`` would have to do for renderer parity: the
        byte its branch would start from, the byte development holds, and the
        development commits in between."""
        needed = self.renderer_commits(tip, commits)
        here = self.blob(tip, RENDERER_PATH)
        dev = self.blob(self.dev_tip, RENDERER_PATH)
        target["renderer"] = {"identical": here is not None and here == dev,
                              "blob": here, "expected": dev,
                              "dev_only_commits": needed}
        return needed

    def renderer_scope_blocked(self, target, tip, commits):
        """Whether parity for ``target`` means importing renderer content that
        nobody approved - decided from the blobs before anything is created.

        The bytes are the only evidence (round 5).  Where the fetched release
        tip already carries the development bytes this change imports nothing,
        whatever put them there; where the change's own result carries them
        the cherry-pick is enough.  Any other difference is closed only by
        taking the renderer from development, which is scope beyond the
        requested change and needs the approval flag or a landed prerequisite
        - on the ``skip`` path exactly as here, and whatever ``git cherry`` or
        a patch id says about how the release got its bytes.
        """
        dev = self.blob(self.dev_tip, RENDERER_PATH)
        if dev is None or self.renderer_closes_difference(tip, commits):
            self.renderer_sync_state(target, tip, commits)
            return False
        needed = self.renderer_sync_state(target, tip, commits)
        if self.renderer_scope_approved(needed):
            return False
        release = target["release"]
        listed = (", ".join(f"{item['id'][:10]} ({item['subject']})"
                            for item in needed)
                  or f"renderer work outside the requested change on {release}")
        target["outcome"] = "blocked"
        target["reason"] = (
            f"{release}: {RENDERER_PATH} differs from {self.dev_branch} and "
            "the requested change's own renderer hunks do not close that "
            "difference, so reaching parity imports "
            + (f"{len(needed)} renderer commit(s) already on "
               f"{self.dev_branch}" if needed else
               f"renderer content from {self.dev_branch}")
            + f" beyond it: {listed}. That is additional scope, so nothing was "
            f"created for {release}; re-run with --approve-renderer-scope to "
            "import it (ADR-0014 forbids a release-only renderer edit instead)")
        self.mark(f"{release} needs renderer scope that was not approved")
        return True

    def renderer_closes_difference(self, tip, commits):
        """Whether the change's own renderer hunks take ``tip`` to the
        development bytes, answered from the blobs alone.

        The release's bytes must be where the hunks start and the change's
        result must be where they end; a change that never edits the renderer
        closes nothing, whatever its own tree happens to hold (round 5 - the
        tree of every commit on development carries development's bytes).
        """
        dev = self.blob(self.dev_tip, RENDERER_PATH)
        if dev is None:
            return True
        if self.blob(tip, RENDERER_PATH) == dev:
            return True
        return (self.blob(commits[-1]["id"], RENDERER_PATH) == dev
                and self.blob(f"{commits[0]['id']}^1", RENDERER_PATH)
                == self.blob(tip, RENDERER_PATH))

    def renderer_scope_approved(self, needed):
        """Whether importing ``needed`` is approved: by the explicit flag, or
        because the only commit involved is the shared prerequisite this run
        was told to wait for, which is not unrelated scope."""
        if getattr(self.args, "approve_renderer_scope", False):
            return True
        prerequisite = self.report.get("prerequisite") or {}
        commit = (prerequisite.get("commit")
                  if prerequisite.get("merged") else None)
        return bool(commit) and all(item["id"] == commit for item in needed)

    def sync_shared_renderer(self, target, worktree, needed, why):
        """Bring the shared renderer to the development bytes on an already
        prepared branch.  ADR-0014 makes byte identity a development-first
        property, so the content comes from development as its own reviewable
        commit; it is never edited onto the release branch."""
        take = self.git("checkout", self.dev_tip, "--", RENDERER_PATH,
                        cwd=worktree)
        if take.returncode != 0:
            target["outcome"] = "blocked"
            target["reason"] = ("could not take the shared renderer from "
                                "development: " + take.stderr.strip()[-300:])
            self.mark(f"cannot sync the renderer for {target['release']}")
            return False
        body = [why]
        if needed:
            body.append(f"Renderer commits already on {self.dev_branch} that "
                        "this takes in, beyond the requested change:\n"
                        + "\n".join(f"- {item['id']} {item['subject']}"
                                    for item in needed))
        subject = (f"{Path(RENDERER_PATH).stem}: Sync the shared renderer "
                   "with development")
        message = (f"{subject}\n\n" + "\n\n".join(body)
                   + f"\n\nThis commit carries {RENDERER_PATH} only, "
                   "byte-identical with development as ADR-0014 requires; "
                   "release-local adapter configuration is unchanged "
                   "(ADR-0013).\n\n+semver: patch\n")
        committed = self.git("commit", "-q", "--no-gpg-sign", "-m", message,
                             cwd=worktree)
        if committed.returncode != 0:
            target["outcome"] = "blocked"
            target["reason"] = ("the renderer sync commit could not be "
                                "created: " + committed.stderr.strip()[-300:])
            self.mark(f"cannot commit the renderer sync for "
                      f"{target['release']}")
            return False
        return True

    def complete_renderer_parity(self, target, worktree, tip, commits):
        """Take the renderer from development when the cherry-picked change
        alone did not leave it byte-identical there (ADR-0014).

        The bytes decide, once the picks ran, and importing them needs the
        extra scope approved: an unapproved difference is reported blocked
        here rather than left for ``verify`` to find, because taking the
        development bytes is the only thing that closes it and a release-only
        renderer edit is never the alternative.
        """
        dev = self.blob(self.dev_tip, RENDERER_PATH)
        if dev is None:
            return True
        here = self.out("rev-parse", f"HEAD:{RENDERER_PATH}", cwd=worktree)
        if here == dev:
            return True
        needed = self.renderer_commits(tip, commits)
        if not self.renderer_scope_approved(needed):
            release = target["release"]
            listed = (", ".join(f"{item['id'][:10]} ({item['subject']})"
                                for item in needed)
                      or f"renderer work outside the requested change on "
                         f"{release}")
            target["outcome"] = "blocked"
            target["reason"] = (
                f"{release}: the cherry-picked change leaves "
                f"{RENDERER_PATH} differing from {self.dev_branch}, and "
                f"closing that difference imports renderer content beyond the "
                f"requested change: {listed}; nothing is published for "
                f"{release} until the extra scope is approved with "
                "--approve-renderer-scope (ADR-0014)")
            self.mark(f"{release} needs renderer scope that was not approved")
            return False
        requested = self.report["source"]["commits"][0]["subject"]
        why = (f"The backport of {requested[:70]} leaves {RENDERER_PATH} short "
               "of the development bytes: renderer parity is a "
               "development-first property, so it is taken from development "
               "here instead of being edited onto the release branch.")
        return self.sync_shared_renderer(target, worktree, needed, why)

    def adaptation_unrequested(self, target, gap):
        """``--adaptation`` carries the release-specific work a *decision*
        approved.  Given for a target with neither a dependency gap nor a
        recorded decision it is scope nobody asked for, and committing it
        would make the backport contain changes the release was never assessed
        for (ADR-0013)."""
        release = target["release"]
        patch = self.adaptations.get(release)
        if not patch or gap or self.decisions.get(release) == "backport":
            return False
        target["outcome"] = "blocked"
        target["reason"] = (
            f"{release}: the adaptation {patch} was passed for a release with "
            "no declared dependency gap and no --decision "
            f"{release}=backport, so it is scope beyond the requested change "
            f"and was not committed; {release} is reported incomplete with "
            "nothing created for it. Pass the patch only together with the "
            "decision it belongs to")
        self.mark(f"the adaptation for {release} was never asked for")
        return True

    def adaptation_edits_renderer(self, target):
        """Refuse a release-specific adaptation that edits the shared renderer
        on a release branch, before anything is created: that is the defect
        ADR-0014 calls out, and the shared part belongs on development."""
        patch = self.adaptations.get(target["release"])
        if not patch or not patch_touches(patch, RENDERER_PATH):
            return False
        target["outcome"] = "blocked"
        target["reason"] = (
            f"{target['release']}: the adaptation {patch} edits "
            f"{RENDERER_PATH} on a release branch, which ADR-0014 treats as a "
            "defect rather than a backport, so nothing was created for "
            f"{target['release']}. Move that part into a patch against "
            "development and pass it with "
            f"--renderer-prerequisite {target['release']}=<patch>; the "
            "adaptation then carries adapter changes only")
        self.mark(f"the adaptation for {target['release']} edits the shared "
                  "renderer")
        return True

    # --- shared renderer prerequisites: development first, then resume ------

    def plan_prerequisite(self, work, commits, short):
        """Prepare the shared development work a release backport cannot do
        without, or verify that it has landed (ADR-0014).

        New shared renderer behaviour is written on freshly fetched
        development first: it gets a branch ``backport/<short>-renderer`` of
        its own, cut from the fetched development tip, and the affected
        releases wait for that commit instead of receiving a release-only
        renderer edit.  Waiting is decided by history rather than by trust -
        the prerequisite counts as landed only when its commit is an
        ancestor of the freshly fetched development tip.
        """
        patches = dict(self.prereq_patches)
        ref = getattr(self.args, "resume_prerequisite", None)
        if not patches and not ref:
            return True
        branch = f"backport/{short}-renderer"
        worktree = self.repo / WORKTREES_DIRNAME / f"{short}-renderer"
        blocking = sorted(patches) or [t["release"] for t in work]
        self.prereq_branch, self.prereq_worktree = branch, worktree
        found = None
        if ref:
            found = self.out("rev-parse", "--verify", "--quiet",
                             f"{ref}^{{commit}}")
            if found is None:
                self.stop(f"cannot resolve the shared prerequisite {ref}; "
                          "nothing was prepared or resumed")
                return False
            if not self.out("for-each-ref", f"refs/heads/{ref}"):
                branch = branch if self.git(
                    "show-ref", "--verify", "--quiet",
                    f"refs/heads/{branch}").returncode == 0 else None
        else:
            found = self.out("rev-parse", "--verify", "--quiet",
                             f"refs/heads/{branch}")
        merged = bool(found) and self.git(
            "merge-base", "--is-ancestor", found,
            self.dev_tip).returncode == 0
        self.report["prerequisite"] = {
            "branch": branch,
            "worktree": str(worktree) if worktree.exists() else None,
            "commit": found, "merged": merged, "blocking": blocking,
            "resume": "", "checks": []}
        if merged:
            self.report["prerequisite"]["resume"] = (
                f"the prerequisite commit {found[:10]} is merged into "
                f"{self.dev_branch}; {', '.join(blocking)} continue with the "
                "backport")
            self.check_prerequisite(worktree)
            return True
        if found is None:
            distinct = list(dict.fromkeys(patches.values()))
            if len(distinct) > 1:
                self.stop("a shared renderer prerequisite is one branch with "
                          "one patch; pass the same patch file for every "
                          "release that shares it")
                return False
            if not distinct:
                self.stop("cannot prepare the shared renderer prerequisite "
                          f"for {', '.join(blocking)}: no patch was given and "
                          f"no prerequisite branch exists yet")
                return False
            # prepared only once a release really waits for it, so a run whose
            # targets all turn out to need nothing leaves no branch behind
            self.prereq_pending = distinct[0]
            return True
        self.report["prerequisite"]["resume"] = self.resume_text(
            branch, found, commits)
        self.check_prerequisite(worktree)
        return True

    def create_prerequisite(self, patch, commits):
        """Cut the prerequisite branch from the fetched development tip and
        commit the shared change on it; the affected releases then wait."""
        branch, worktree = self.prereq_branch, self.prereq_worktree
        blocking = self.report["prerequisite"]["blocking"]
        self.prereq_pending = None
        if worktree.exists():
            self.prerequisite_failed(
                f"worktree path {worktree} already exists; refusing to touch "
                "existing work, so no shared prerequisite was prepared")
            return True
        worktree.parent.mkdir(parents=True, exist_ok=True)
        added = self.git("worktree", "add", "-q", "-b", branch, str(worktree),
                         self.dev_tip)
        if added.returncode != 0:
            self.prerequisite_failed("could not create the prerequisite "
                                     "worktree from the fetched development "
                                     "tip: " + added.stderr.strip()[-300:])
            return True
        applied = self.git("apply", "--index", patch, cwd=worktree)
        if applied.returncode != 0:
            self.discard_prerequisite(worktree, branch)
            self.prerequisite_failed(
                f"the shared renderer prerequisite patch {patch} does not "
                f"apply to {self.dev_branch} {self.dev_tip[:10]}: "
                + applied.stderr.strip()[-300:])
            return True
        subject = (f"{Path(RENDERER_PATH).stem}: Add the shared renderer "
                   "support the release backport needs")
        message = (
            f"{subject}\n\n"
            f"Shared prerequisite for the {', '.join(blocking)} backport of "
            f"{commits[0]['id'][:10]} ({commits[0]['subject']}): those releases "
            f"cannot be served without it, and {RENDERER_PATH} stays "
            "byte-identical on every branch, so the shared part lands here "
            "first and is backported from here (ADR-0014). Nothing was "
            "changed on a release branch for it.\n\n"
            f"Verify that this commit is merged into {self.dev_branch} before "
            "continuing the affected backports; see --resume-prerequisite.\n\n"
            "+semver: feature\n")
        committed = self.git("commit", "-q", "--no-gpg-sign", "-m", message,
                             cwd=worktree)
        if committed.returncode != 0:
            self.discard_prerequisite(worktree, branch)
            self.prerequisite_failed(
                f"the shared renderer prerequisite patch {patch} staged "
                "nothing on the development tip: "
                + committed.stderr.strip()[-300:])
            return True
        commit = self.out("rev-parse", "HEAD", cwd=worktree)
        self.report["prerequisite"].update({"branch": branch,
                                            "worktree": str(worktree),
                                            "commit": commit})
        self.report["prerequisite"]["resume"] = self.resume_text(
            branch, commit, commits)
        self.check_prerequisite(worktree)
        return True

    def discard_prerequisite(self, worktree, branch):
        """Undo the prerequisite branch and worktree this run just created;
        work of ours, created seconds ago, so nothing of anyone else is lost."""
        self.git("worktree", "remove", "--force", str(worktree))
        self.git("branch", "-D", branch)

    def prerequisite_failed(self, reason):
        """No prerequisite exists and none could be prepared: the affected
        releases are reported blocked, never paused, and never completed."""
        self.prerequisite_error = reason
        self.mark(reason)

    def check_prerequisite(self, worktree):
        """Run this run's check command on the prerequisite branch, so the
        shared change is tested where it lands, not only after backporting."""
        prerequisite = self.report["prerequisite"]
        if not worktree.exists():
            prerequisite["checks"] = [
                {"name": "repository-checks",
                 "command": self.args.check_command, "result": "not-run",
                 "detail": f"the prerequisite worktree {worktree} is gone; its "
                           "checks ran when the branch was prepared"},
                {"name": "yocto-acceptance-build", "command": None,
                 "result": "not-run", "detail": YOCTO_ACCEPTANCE_REASON}]
            return
        prerequisite["checks"] = self.run_checks(worktree)
        if any(check["result"] == "failed"
               for check in prerequisite["checks"]):
            self.mark("the shared renderer prerequisite failed its checks")

    def prerequisite_blocks(self, target):
        prerequisite = self.report.get("prerequisite") or {}
        return bool(prerequisite) and not prerequisite["merged"] and (
            target["release"] in prerequisite["blocking"])

    def carried_flags(self, target):
        """The arguments this run was shaped by, as argv items: the resumed run
        has to reach the same answers about the change, and an argument missing
        here makes it a different run wearing this one's name.  Paths are
        resolved against this run's directory so the command works from
        anywhere, and ``shlex.join`` does the quoting when the list is rendered.

        Two things are deliberately not echoed.  An end-of-life inclusion is
        emitted only for the release being resumed, because ``--include-eol``
        selects a target on its own and would have the pasted command process -
        and fail on the existing branch of - a release that finished while this
        one waited.  And renderer scope approval is not replayed:
        ``--approve-renderer-scope`` approves the development renderer commits
        the maintainer was shown, and by the time the prerequisite has merged,
        development may have gained others.  The note says so."""
        args = self.args
        flags = ["--repo", str(self.repo)]
        for flag, value in (("--remote", getattr(args, "remote", None)),
                            ("--release-table",
                             local_path(getattr(args, "release_table", None))),
                            ("--layer-facts",
                             local_path(getattr(args, "layer_facts", None))),
                            ("--check-command",
                             getattr(args, "check_command", None)),
                            ("--acceptance-command",
                             getattr(args, "acceptance_command", None))):
            if value:
                flags += [flag, str(value)]
        for release in sorted(self.adaptations):
            flags += ["--adaptation",
                      f"{release}={local_path(self.adaptations[release])}"]
        for release in sorted(self.decisions):
            flags += ["--decision", f"{release}={self.decisions[release]}"]
        if target in {w.lower() for w in args.include_eol}:
            flags += ["--include-eol", target]
        return flags

    def resume_text(self, branch, commit, commits):
        source = self.report.get("source") or {}
        # the printed command must re-select *this* change after development
        # advances, so it names the resolved identity: the pull-request ref
        # (which selects every landed commit of it), or the landed commit's
        # own oid - never the typed ``HEAD`` or a tag that later means a
        # different commit
        if source.get("kind") == "pull" and source.get("pr"):
            # a shell reads a bare ``#179`` as the start of a comment, which
            # would turn the printed command into one that resumes nothing;
            # ``shlex.join`` quotes it, as it quotes every other argument here
            ref = f"#{source['pr']}"
        else:
            ref = commits[0]["id"][:10]
        blocking = (self.report.get("prerequisite") or {}).get("blocking") or []
        # an end-of-life series is only selectable together with its
        # --include-eol flag, which ``carried_flags`` echoes; with a single
        # release waiting the command is printable in fully runnable form, and
        # several releases resume one at a time, so there the release stays a
        # placeholder the maintainer fills in
        target = blocking[0] if len(blocking) == 1 else "<release>"
        command = (["backport.py", "run", "--source", ref, "--target", target]
                   + self.carried_flags(target)
                   + ["--resume-prerequisite", branch or commit[:10]])
        # anything the maintainer has to know goes in the sentence above the
        # command, never after it: text behind a command is a shell syntax
        # error the moment the line is pasted, and a note in the middle of the
        # argument list is read as more arguments
        eol = {w.lower() for w in getattr(self.args, "include_eol", None) or []}
        notes = ""
        if target == "<release>" and eol:
            notes += ("Add --include-eol <release> for an end-of-life "
                      "series. ")
        if getattr(self.args, "approve_renderer_scope", False):
            notes += ("Renderer scope approval is not carried over: add "
                      "--approve-renderer-scope again if development gained "
                      "renderer commits meanwhile. ")
        return (f"the shared renderer prerequisite "
                f"{branch or commit[:10]} (commit {commit[:10]}) is not merged "
                f"into {self.dev_branch} yet, so the affected releases are "
                f"paused. Land it on {self.dev_branch}, then resume one "
                f"release at a time - the branches of the other releases "
                f"already exist. {notes}\n{shlex.join(command)}")

    def pause_for_prerequisite(self, target, commits, tip):
        """Hold an affected release back until the prerequisite is on
        development: no branch, no worktree, no renderer edit.  A release that
        turns out to hold the change already was reported earlier, so what is
        paused here really does depend on the shared work."""
        release = target["release"]
        if self.prereq_pending:
            self.create_prerequisite(self.prereq_pending, commits)
        if self.prerequisite_error:
            target["outcome"] = "blocked"
            target["reason"] = (f"{release}: {self.prerequisite_error}, so "
                                "nothing was created for this release")
            return
        self.renderer_sync_state(target, tip, commits)
        prerequisite = self.report["prerequisite"]
        target["decision"] = "paused"
        target["outcome"] = "paused"
        how = self.resume_text(prerequisite["branch"],
                               prerequisite["commit"], commits)
        target["reason"] = (
            f"{release}: this backport needs shared renderer behaviour that "
            f"{self.dev_branch} does not have yet, so it waits for the "
            f"prerequisite rather than getting a release-only renderer edit; "
            f"nothing was created for {release}. {how}")

    def await_decision(self, target, gap):
        """First producer of ``awaiting-decision``: the release is assessed and
        reported, and nothing about it is created or committed."""
        release = target["release"]
        assessment = self.fill_assessment(target, gap,
                                         self.report["source"]["commits"])
        target["decision"] = "awaiting-decision"
        target["outcome"] = "awaiting-decision"
        target["reason"] = (
            f"{release} cannot support what this change needs "
            f"({assessment['obstacle']}); estimated effort "
            f"{assessment['effort']}, recommendation "
            f"{assessment['recommendation']}. No branch, worktree or commit "
            f"was created for {release}. Answer with --decision "
            f"{release}=skip, or with --decision {release}=backport "
            f"--adaptation {release}=<patch> for the release-specific "
            "adaptation")
        self.mark(f"{release} awaits a backport-or-skip decision")

    def adaptation_missing(self, target, gap):
        """``backport`` was decided, but the release-specific adaptation is
        work of its own that was never supplied: report, never invent."""
        release = target["release"]
        assessment = self.fill_assessment(target, gap,
                                         self.report["source"]["commits"])
        target["outcome"] = "blocked"
        target["reason"] = (
            f"{release} was decided `backport`, but {assessment['obstacle']}. "
            "The release-specific adaptation is not part of the requested "
            "change and was not supplied, so it cannot be written here "
            "without guessing the intent: re-run with --adaptation "
            f"{release}=<patch> (see the assessment for what it must contain). "
            "Nothing was created for this release")
        self.mark(f"{release} needs a release-specific adaptation that was "
                  "not supplied")

    def recheck_prepared(self, target, gap):
        """Run again the verdicts a reused branch had earned, on the content it
        has now.

        Reuse continues work, never a verdict (round 5): the declared
        dependency gap is re-checked against the branch as it stands, and the
        adaptation commit is named in the report so ``verify`` runs the
        ADR-0013 defaults check over it again.  A gap whose facts went missing
        on the rerun was already refused before anything was re-attached.
        """
        release = target["release"]
        patch = self.adaptations.get(release)
        if patch:
            target["adaptation"] = {
                "patch": str(Path(patch).resolve()), "commit": target["commit"],
                "subject": (
                    f"{self.change_area(self.report['source']['commits'])}: "
                    f"Adapt the backported change for {release}")}
        if not gap:
            return True
        self.fill_assessment(target, gap, self.report["source"]["commits"])
        return self.gap_resolved_by(target, gap, target["commit"])

    def prepare_skip(self, target, gap, commits, short):
        """A skipped feature stays unexposed in the BitBake adapter; the only
        thing prepared is the shared renderer sync that ADR-0014 requires, and
        unused renderer code is acceptable."""
        release = target["release"]
        assessment = self.fill_assessment(target, gap, commits)
        tip = self.fetched_tip(target, release)
        if tip is None:
            return
        dev = self.blob(self.dev_tip, RENDERER_PATH)
        here = self.blob(tip, RENDERER_PATH)
        needed = self.renderer_sync_state(target, tip, commits)
        if here == dev:
            # The bytes are the whole question (round 5): how the release got
            # to them is history, and a parity it reached through
            # development-only commits imports nothing new for this run -
            # renderer.dev_only_commits says what it rests on.
            target["outcome"] = "skipped"
            assessment["renderer_sync"] = (
                "not needed; already byte-identical with development"
                + (" through the development-only commits named in "
                   "renderer.dev_only_commits" if needed else ""))
            target["reason"] = (
                f"{release}: the feature stays unexposed in the BitBake "
                f"adapter and {RENDERER_PATH} is already byte-identical with "
                "development; nothing was created for this release")
            return
        # the sync below publishes the development bytes on this release;
        # they may only come from what the requested change itself brings,
        # from an approved import of the development-only renderer commits,
        # or from a landed prerequisite - never unasked, whatever path the
        # bytes take to get here (ADR-0014).  When the source's own tree
        # already shows the development bytes the sync looks free, but if
        # the release is behind, those bytes only exist there *through*
        # development-only renderer commits, and importing them is scope
        # the maintainer must approve like any other
        if not (self.renderer_closes_difference(tip, commits)
                or self.renderer_scope_approved(needed)):
            target["outcome"] = "blocked"
            assessment["renderer_sync"] = ("needs changes beyond this "
                                           "change; refused")
            listed = ", ".join(f"{item['id'][:10]} ({item['subject']})"
                               for item in needed)
            target["reason"] = (
                f"{release}: keeping the feature unexposed still needs "
                f"{RENDERER_PATH} to reach byte identity with development, "
                "and closing that difference means changes beyond this one "
                "that nobody approved"
                + (f": {listed}" if listed else "")
                + ". It is shared work and belongs on a prerequisite "
                "branch of its own (ADR-0014), so this release is reported "
                "incomplete instead of a release-only renderer edit; "
                "approve the extra renderer scope with "
                "--approve-renderer-scope or prepare the shared change on "
                "development first")
            self.mark(f"{release} needs renderer changes beyond this "
                      "change")
            return
        worktree, reused = self.open_worktree(target, release, short, tip,
                                              commits, gap)
        if worktree is None:
            return
        if reused and self.out("rev-parse", f"HEAD:{RENDERER_PATH}",
                              cwd=worktree) == self.blob(
                              self.dev_tip, RENDERER_PATH):
            # already synced by the run that prepared it; nothing to redo,
            # but the work is this run's prepared skip branch and may go on
            # to verify and publish exactly like a freshly built one
            target["commit"] = self.out("rev-parse", "HEAD", cwd=worktree)
            assessment["renderer_sync"] = ("synced from development; the only "
                                          "commit on this branch")
            target["reason"] = (
                f"{release}: the feature stays unexposed in the BitBake "
                f"adapter and only {RENDERER_PATH} was synced to byte "
                "identity with development, on the branch this work "
                "prepared earlier")
            target["outcome"] = "prepared"
            self.record_run(target, short, commits, tip, gap)
            return
        requested = self.report["source"]["commits"][0]["subject"]
        why = (f"The requested change ({requested}) stays unexposed on "
               f"{release}: {assessment['obstacle']}. No adapter wiring and no "
               "feature commit are included, and renderer code that stays "
               "unused here is acceptable.")
        if not self.sync_shared_renderer(target, worktree, needed, why):
            return
        assessment["renderer_sync"] = ("synced from development; the only "
                                       "commit on this branch")
        target["commit"] = self.out("rev-parse", "HEAD", cwd=worktree)
        target["reason"] = (
            f"{release}: the feature stays unexposed in the BitBake adapter "
            "(no adapter wiring, no feature commit); the decision was `skip`, "
            f"so only {RENDERER_PATH} was synced to byte identity with "
            "development")
        target["outcome"] = "prepared"
        self.record_run(target, short, commits, tip, gap)

    def apply_adaptation(self, target, gap, commits, worktree):
        """Commit the caller-authored release-specific adaptation as its own
        commit, so it stays distinguishable from the requested change."""
        release = target["release"]
        patch = self.adaptations[release]
        if gap:
            self.fill_assessment(target, gap, commits)
        applied = self.git("apply", "--index", patch, cwd=worktree)
        if applied.returncode != 0:
            target["outcome"] = "blocked"
            target["reason"] = (
                f"the {release} adaptation {patch} does not apply to "
                f"{target['branch']} ({applied.stderr.strip()[-300:]}); the "
                "cherry-picked work is kept locally and nothing is published "
                "for this release")
            self.mark(f"the adaptation for {release} does not apply")
            return False
        subject = (f"{self.change_area(commits)}: Adapt the backported change "
                   f"for {release}")
        obstacle = (target["assessment"]["obstacle"] if target["assessment"]
                    else "no declared upstream gap")
        base = (self.heads.get(release) or "")[:10]
        message = (
            f"{subject}\n\n"
            "Release-specific adaptation, not part of the requested change: "
            f"{obstacle}\n\n"
            f"Adaptation authored for {release} against {base}; the release "
            "defaults and adapter behaviour are kept as they are (ADR-0013) "
            f"and {RENDERER_PATH} is untouched here (ADR-0014).\n\n"
            "+semver: patch\n")
        committed = self.git("commit", "-q", "--no-gpg-sign", "-m", message,
                             cwd=worktree)
        if committed.returncode != 0:
            target["outcome"] = "blocked"
            target["reason"] = (
                f"the {release} adaptation {patch} staged nothing: "
                + committed.stderr.strip()[-300:])
            self.mark(f"the adaptation for {release} changed nothing")
            return False
        target["adaptation"] = {
            "patch": str(Path(patch).resolve()),
            "commit": self.out("rev-parse", "HEAD", cwd=worktree),
            "subject": subject,
        }
        target["commit"] = target["adaptation"]["commit"]
        return self.gap_resolved_by(target, gap,
                                    target["adaptation"]["commit"])

    def provide_or_replaces(self, commit, name):
        """Whether the branch at ``commit`` resolves the dependency ``name``:
        it defines it itself, or nothing in the prepared tree references it
        anymore.  Replacing an unavailable value with a supported equivalent
        *is* the normal adaptation (#190); a reference that survives anywhere
        in the tree keeps the gap open, whether or not the file carrying it
        was one of the paths this change touched (round 5)."""
        return (self.provided_in(commit, name)
                or not self.references(name, commit, ()))

    def gap_resolved_by(self, target, gap, commit):
        """Whether the work at ``commit`` really resolves the declared gap;
        assessed the same way whether the adaptation was committed now or
        found already on a reused branch."""
        release = target["release"]
        unresolved = [item["name"] for item in gap
                      if not self.provide_or_replaces(commit, item["name"])]
        if unresolved:
            target["outcome"] = "blocked"
            target["reason"] = (
                f"the {release} adaptation still leaves "
                f"{', '.join(unresolved)} unresolved: what this change needs "
                "from upstream is not provided by this branch and nothing "
                "here replaces it, so the intent stays ambiguous; nothing is "
                "published for this release")
            self.mark(f"the adaptation for {release} leaves the upstream "
                      "dependency unresolved")
            return False
        return True

    def change_area(self, commits):
        subject = (commits[0].get("subject") or "")
        area, sep, _ = subject.partition(":")
        return area.strip() if sep and 0 < len(area.strip()) <= 40 else "backport"

    def release_defaults_check(self, target):
        """ADR-0013: an adaptation may add to a release branch, it may not
        rewrite the settings that are release-local.

        A setting survives in more than one way to be undone: the line that
        sets it can be removed, or a later line in the same file can assign
        the same variable again.  Line counting alone passes the second case,
        so what is compared is the value each variable effectively holds at
        the end of the file."""
        release = target["release"]
        paths = self.changed_paths(self.heads[release], target["commit"])
        diverging = self.divergent_paths(release, paths)
        lost = []
        for path in diverging:
            before = self.git("show", f"{self.heads[release]}:{path}")
            after = self.git("show", f"{target['commit']}:{path}")
            if before.returncode != 0 or after.returncode != 0:
                continue
            left = Counter(line.strip() for line in after.stdout.splitlines())
            for line in before.stdout.splitlines():
                text = line.strip()
                if not text or not ASSIGNMENT_RE.match(text):
                    continue
                if left[text] > 0:
                    left[text] -= 1
                elif (path, text) not in lost:
                    lost.append((path, text))
            released = effective_assignments(before.stdout)
            shipped = effective_assignments(after.stdout)
            for name, value in released.items():
                if shipped.get(name) != value and (
                        path, f"{name} = {value}") not in lost:
                    lost.append((path, f"{name} resolves to {value} on "
                                    f"{release} but to "
                                    f"{shipped.get(name, 'nothing')} after "
                                    "the adaptation"))
        return {"name": "release-local-defaults", "command": None,
                "result": "failed" if lost else "passed",
                "detail": (("the adaptation changed release-local settings, "
                            "which ADR-0013 keeps as they are: "
                            + ", ".join(f"{path}: {text}"
                                        for path, text in lost)) if lost else
                           ("every release-local setting in "
                            f"{', '.join(diverging) or ', '.join(paths)} still "
                            "resolves to the value it had on "
                            f"{release}"))}
    def check_equivalence(self, target, release, tip, commits):
        """Whether ``release`` already holds this change - by content alone.

        One rule: for every path the change touches, the fetched release
        tip holds the same type, mode and blob as the source's result.  Nothing
        else is equivalence - no patch-id, no line matching, no reverse-applied
        patch.
        Those inferred a verdict from how the change arrived, and each round
        found a history the inference read wrong (a revert, a swap, a later
        edit).  Everything else is git's own answer: a cherry-pick that comes
        out empty is ``already_applied`` with the pick's own evidence, a
        conflict stops for a human (ADR-0013), and a release that edited an
        unrelated line of the same file lands in exactly those two outcomes.
        """
        paths = self.touched_paths(commits) or []
        same, differing = [], []
        for path in paths:
            if self.path_state(tip, path) \
                    == self.path_state(commits[-1]["id"], path):
                same.append(path)
            else:
                differing.append(path)
        equivalent = bool(paths) and not differing
        evidence = ("content: byte-identical, mode included, with the "
                    f"{release} tip for "
                    + (", ".join(same) if same else "no touched path")) + (
            f"; different content or mode for {', '.join(differing)}"
            if differing else "")
        target["equivalence"] = {"checked": True, "equivalent": equivalent,
                                 "evidence": evidence}
        if equivalent:
            target["decision"] = "already-backported"
            target["outcome"] = "already-backported"
            target["reason"] = (
                f"{release} already contains this change; no branch or "
                "duplicate commit was created")
            self.mark(f"{release} already contains this change")
        return equivalent

    def verify(self):
        for target in self.report["targets"]:
            if target["outcome"] != "prepared":
                continue
            worktree = Path(target["worktree"])
            expected = self.out("rev-parse",
                                f"{self.dev_tip}:{RENDERER_PATH}")
            got = self.out("rev-parse",
                           f"{target['commit']}:{RENDERER_PATH}")
            identical = expected is not None and got is not None \
                and expected == got
            target["renderer"] = {
                "identical": identical, "blob": got, "expected": expected,
                "dev_only_commits": self.renderer_commits(
                    self.heads.get(target["release"]),
                    self.report["source"]["commits"])}
            if not identical:
                target["reason"] = (
                    f"{RENDERER_PATH} on this branch is not byte-identical "
                    "to the fetched development tip (ADR-0014); nothing will "
                    "be published for this release until renderer parity is "
                    "resolved")
                self.mark(f"renderer parity failed for {target['release']}")
                continue
            target["checks"] = self.run_checks(worktree)
            broken = [check["name"] for check in target["checks"]
                      if check["result"] != "passed"
                      and not (check["result"] == "not-run"
                               and check.get("command") is None)]
            if broken:
                target["reason"] = (
                    f"{', '.join(broken)} did not pass in the prepared "
                    "worktree (a check that ran nothing did not pass); "
                    "nothing is published for this release")
                self.mark(f"checks failed for {target['release']}")
            if target.get("adaptation"):
                defaults = self.release_defaults_check(target)
                target["checks"].append(defaults)
                if defaults["result"] == "failed":
                    target["reason"] = (
                        f"the release-specific adaptation for "
                        f"{target['release']} rewrote release-local "
                        "configuration, which ADR-0013 keeps as it is; the "
                        "branch is kept locally and not published")
                    self.mark(f"release-local defaults changed for "
                              f"{target['release']}")
        return True

    def executed_counts(self, proc):
        """``(executed, skipped)`` test counts read out of a check command's
        own output, or ``(None, None)`` when it reports no counts at all.

        A pytest summary ("5 passed, 3 skipped in 0.12s") says what actually
        ran; an exit status alone does not.  The repository's own acceptance
        suite deselects its ``integration`` marker unless explicitly selected
        (``tests/integration/conftest.py``), and pytest exits 0-style clean
        with "no tests ran" - green output whose executed count is zero."""
        text = proc.stdout + proc.stderr
        counts = {name: re.search(rf"(\d+) {name}s?", text)
                  for name in ("passed", "skipped", "failed", "error")}
        if not any(counts.values()):
            if "no tests ran" in text.lower() or proc.returncode == 5:
                return 0, 0
            return None, None
        return (sum(int(m.group(1))
                    for m in (counts["passed"], counts["failed"],
                              counts["error"]) if m),
                int(counts["skipped"].group(1)) if counts["skipped"] else 0)

    #: The summary words of a pytest run: together with exit code 5 ("no tests
    #: were collected") and with a command that names pytest itself they say a
    #: check reports its own executed counts, which is what decides whether the
    #: executed-count rule applies to it (round 5).
    PYTEST_MARKERS = (" passed", " skipped", "no tests ran")

    def pytest_shaped(self, command, proc):
        """Whether ``command`` ran pytest, as far as this report can tell."""
        text = (proc.stdout + proc.stderr).lower()
        return ("pytest" in (command or "").lower()
                or proc.returncode == 5
                or any(marker in text for marker in self.PYTEST_MARKERS))

    def check_entry(self, name, command, proc, require_evidence=False):
        """One check's report.  ``passed`` requires the command to have
        succeeded, and - whenever the check is pytest-shaped or reports
        execution counts it can be read from, which the acceptance seam always
        promises - to have demonstrably executed something: a suite that
        collected without running, or that skipped everything, checked nothing
        and reads ``not-run``, never ``passed``.  An arbitrary shell command
        keeps plain exit-status semantics; its command says nothing about what
        it executed.  Anything that failed or errored is ``failed``."""
        executed, skipped = self.executed_counts(proc)
        output = (proc.stdout + proc.stderr).strip()
        shaped = self.pytest_shaped(command, proc)
        entry = {"name": name, "command": command,
                 "executed": executed, "skipped": skipped}
        # pytest exit 5 means "no tests were collected": nothing ran, whatever
        # the skipped count says; exit 0 with a zero executed count likewise
        if executed == 0 and (proc.returncode in (0, 5)
                              or "no tests ran" in output.lower()):
            entry["result"] = "not-run"
            entry["detail"] = (
                "the command exited without failing but executed no test"
                + (f" ({skipped} skipped)" if skipped else "")
                + ", which is not a passed check: " + output[-300:])
        elif executed is None and proc.returncode == 0 and (
                require_evidence or shaped):
            entry["result"] = "not-run"
            entry["detail"] = (
                "no execution evidence: the command exited 0 without reporting "
                "a single executed test, so nothing here shows it built or ran "
                "anything"
                + (f": {output[-300:]}" if output else ""))
        elif proc.returncode == 0:
            entry["result"] = "passed"
            entry["detail"] = ""
        else:
            entry["result"] = "failed"
            entry["detail"] = output[-500:]
        return entry

    def run_checks(self, worktree):
        """Run the check command in ``worktree`` and report the real result;
        Yocto acceptance builds are reported as they ran: a command was given
        for them means their real outcome, none means they were not run."""
        check = _run(self.args.check_command, cwd=worktree, shell=True)
        checks = [self.check_entry("repository-checks",
                                   self.args.check_command, check)]
        acceptance = getattr(self.args, "acceptance_command", None)
        if acceptance:
            built = _run(acceptance, cwd=worktree, shell=True)
            checks.append(self.check_entry("yocto-acceptance-build",
                                           acceptance, built,
                                           require_evidence=True))
        else:
            checks.append({"name": "yocto-acceptance-build", "command": None,
                           "executed": None, "skipped": None,
                           "result": "not-run",
                           "detail": YOCTO_ACCEPTANCE_REASON})
        return checks

    def publish(self):
        slug = repo_slug(self.origin_url)
        for target in self.report["targets"]:
            if target["outcome"] != "prepared":
                continue
            if not target["renderer"].get("identical"):
                continue
            if any(c["result"] != "passed"
                   and not (c["result"] == "not-run"
                            and c.get("command") is None)
                   for c in target["checks"]):
                continue
            branch = target["branch"]
            target["push"]["remote"] = self.origin_name or "origin"
            target["push"]["remote_branch"] = branch
            # never advance a ref that already exists on the maintained
            # remote: another push of this name is someone else's work, and a
            # plain push would either fail or, worse, move their branch
            ahead = self.git("ls-remote", "--heads", self.fetch_url,
                             f"refs/heads/{branch}")
            if ahead.returncode != 0:
                # an unreadable lookup is never permission to push: the only
                # safe assumption is that the ref might already be there
                target["push"]["result"] = "failed"
                target["push"]["detail"] = (
                    f"the remote ref refs/heads/{branch} could not be "
                    "inspected before publishing: "
                    + ahead.stderr.strip()[-200:]
                    + "; nothing was pushed for this release")
                target["outcome"] = "push-failed"
                target["reason"] = (
                    f"{target['release']}: publishing was refused because the "
                    "remote state of the branch name is unknown; the local "
                    "branch is kept and nothing was published")
                self.mark(f"cannot inspect the remote for {branch}")
                continue
            existing = (ahead.stdout.split("\t", 1)[0].strip()
                        if ahead.stdout.strip() else None)
            if existing:
                target["push"]["result"] = "failed"
                target["push"]["detail"] = (
                    f"refs/heads/{branch} already exists on "
                    f"{self.origin_name or self.fetch_url} at {existing}; "
                    "publishing would move it, so nothing was pushed and no "
                    "pull request was opened for this release")
                target["outcome"] = "push-failed"
                target["reason"] = (
                    f"{target['release']}: the branch name {branch} is taken "
                    "on the maintained remote by a commit this run did not "
                    "verify; the local branch is kept, nothing was published")
                self.mark(f"{branch} already exists on the maintained remote")
                continue
            # push exactly the verified commit, not whatever the local branch
            # ref happens to point at by the time publishing runs, and create
            # the ref under a lease that demands it is still absent: a ref
            # created between the lookup above and this push comes back
            # rejected (stale info) instead of being fast-forwarded
            refspec = (f"{target['commit']}:refs/heads/{branch}"
                       if target["commit"] else
                       f"refs/heads/{branch}:refs/heads/{branch}")
            lease = f"--force-with-lease=refs/heads/{branch}:"
            push_url = self.origin_url
            push = self.git("push", "--porcelain", lease, push_url, refspec)
            pushed = (push.returncode == 0
                      and "[new branch]" in (push.stdout or ""))
            if not pushed:
                alt = https_fallback_url(self.origin_url)
                if alt and any(m in push.stderr.lower()
                               for m in FETCH_AUTH_MARKERS):
                    push_url = alt
                    push = self.git("push", "--porcelain", lease, push_url,
                                    refspec)
                    pushed = (push.returncode == 0
                              and "[new branch]" in (push.stdout or ""))
            target["push"]["attempted"] = True
            if pushed:
                target["push"]["result"] = "pushed"
                target["outcome"] = "published"
            elif "stale info" in ((push.stdout or "") + (push.stderr or "")):
                # somebody created this ref while the run was working:
                # publication may create, never move
                tip = self.git("ls-remote", "--heads", self.fetch_url,
                               f"refs/heads/{branch}")
                tip_oid = (tip.stdout.split("\t", 1)[0].strip()
                           if tip.returncode == 0 and tip.stdout.strip()
                           else "an unknown commit")
                target["push"]["result"] = "failed"
                target["push"]["detail"] = (
                    f"refs/heads/{branch} came onto the remote at {tip_oid} "
                    "while this run was publishing; publication is "
                    "create-only, so nothing was pushed and no pull request "
                    "was opened for this release")
                target["outcome"] = "push-failed"
                target["reason"] = (
                    f"{target['release']}: the branch name {branch} became "
                    "someone else's commit on the maintained remote; the "
                    "local branch is kept, nothing was published")
                self.mark(f"{branch} appeared on the maintained remote "
                          "during publishing")
                continue
            else:
                detail = push.stderr.strip()[-500:]
                denied = is_denied(detail)
                target["push"]["result"] = (
                    "permission-denied" if denied else "failed")
                target["push"]["detail"] = detail
                if denied:
                    target["push"]["manual_command"] = shlex.join([
                        "git", "-C", str(self.repo), "push", "--porcelain",
                        lease, push_url, refspec,
                    ])
                target["outcome"] = "push-failed"
                target["reason"] = (
                    "the local backport branch is kept; pushing it was "
                    + ("refused by the remote (permission denied)" if denied
                       else "rejected")
                    + "; local work is preserved")
                self.mark(f"push failed for {target['release']}")
                continue
            first = self.report["source"]["commits"][0]
            provenance = [f"Backported from development commit "
                          f"{first['id']} via `git cherry-pick -x`."]
            if self.report["source"].get("pr"):
                provenance.append(
                    f"Source pull request: "
                    f"{self.report['source'].get('url', '')}".rstrip())
            created = _run(["gh", "pr", "create", "--repo", slug,
                            "--base", target["release"], "--head", branch,
                            "--title",
                            f"[{target['release']}] Backport: "
                            f"{first['subject'][:70]}",
                            "--body", "\n\n".join(provenance)])
            target["pull_request"]["attempted"] = True
            if created.returncode == 0:
                url = next((line.strip() for line in created.stdout.split()
                            if line.strip().startswith("http")), None)
                target["pull_request"]["result"] = "created"
                target["pull_request"]["url"] = url
            else:
                detail = created.stderr.strip()[-500:]
                denied = is_denied(detail)
                target["pull_request"]["result"] = (
                    "permission-denied" if denied else "failed")
                target["pull_request"]["detail"] = detail
                target["reason"] = ("the branch is pushed but the pull "
                                    "request " + ("was refused (permission "
                                                 "denied)" if denied
                                                 else "could not be created"))
                self.mark(f"pull request creation failed for "
                          f"{target['release']}")
        return True

    # --- driver ------------------------------------------------------------

    def execute(self, phases):
        for phase in phases:
            ok = getattr(self, phase)()
            if not ok or self.stopped:
                break
        if not self.stopped:
            missing_problems = bool(self.report["missing"])
            if missing_problems:
                self.mark("some releases could not be processed")
            paused = [target["release"] for target in self.report["targets"]
                      if target["decision"] == "paused"]
            if paused and self.report["status"] == "complete":
                self.report["status"] = "paused"
                self.report["reason"] = (
                    f"{', '.join(paused)} "
                    + self.report["prerequisite"]["resume"])
            elif self.report["status"] == "complete":
                self.report["reason"] = ""
        for target in self.report["targets"]:
            target.pop("outcome", None)
            target.pop("record", None)
        return {"complete": 0, "incomplete": 1, "paused": 1,
                "stopped": 2}[self.report["status"]]


def build_parser():
    parser = argparse.ArgumentParser(
        prog="backport.py",
        description="deterministic backport engine for meta-cyclonedx")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo",
                        default=os.environ.get("META_CX_REPO") or os.getcwd(),
                        help="repository to operate on "
                             "(env META_CX_REPO)")
    common.add_argument("--remote",
                        default=os.environ.get(REMOTE_ENV),
                        metavar="NAME",
                        help="the maintained remote to fetch from and publish "
                             f"to (env {REMOTE_ENV}); chosen, never configured")

    common.add_argument("--release-table",
                        default=os.environ.get("META_CX_RELEASE_TABLE")
                        or LIVE_RELEASE_TABLE_URL,
                        help="URL or path of the current Yocto release table "
                             "(env META_CX_RELEASE_TABLE)")
    sel = argparse.ArgumentParser(add_help=False)
    sel.add_argument("--target", action="append", default=[],
                     metavar="RELEASE", help="restrict to this release "
                                             "(repeatable)")
    sel.add_argument("--include-eol", action="append", default=[],
                     metavar="RELEASE", help="request an end-of-life release "
                                             "explicitly (repeatable)")
    sel.add_argument("--decision", action="append", default=[],
                     metavar="REL=VALUE",
                     choices=None,
                     help="recorded user decision: REL=backport|skip")
    sel.add_argument("--layer-facts",
                     default=os.environ.get("META_CX_LAYER_FACTS"),
                     metavar="PATH",
                     help="JSON file declaring which upstream-layer "
                          "dependencies each release's revisions provide "
                          "(env META_CX_LAYER_FACTS)")
    sel.add_argument("--adaptation", action="append", default=[],
                     metavar="REL=PATCH",
                     help="patch file with the release-specific adaptation "
                          "for a declared dependency gap (repeatable)")
    sel.add_argument("--acceptance-command",
                     default=os.environ.get("META_CX_ACCEPTANCE_COMMAND"),
                     metavar="CMD",
                     help="command that runs the Yocto acceptance builds in "
                          "the prepared worktree (env "
                          "META_CX_ACCEPTANCE_COMMAND); without it they are "
                          "reported not-run, never as passed")

    sel.add_argument("--approve-renderer-scope", action="store_true",
                     help="approve importing development-only renderer "
                          "commits into the backported branches, which is "
                          "scope beyond the requested change (ADR-0014)")
    sel.add_argument("--renderer-prerequisite", action="append", default=[],
                     metavar="REL=PATCH",
                     help="patch with the new shared renderer behaviour "
                          "REL needs; it is prepared on a development-based "
                          "prerequisite branch and REL stays paused until it "
                          "is merged (repeatable)")
    sel.add_argument("--resume-prerequisite", metavar="REF",
                     default=None,
                     help="resume the paused releases of this run by naming "
                          "the prerequisite branch or commit that has to be "
                          "merged into development first")
    src = argparse.ArgumentParser(add_help=False)
    src.add_argument("--source", required=True,
                     help="commit, HEAD, or pull request (#179, pull/179)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("resolve-source", parents=[common, src])
    sub.add_parser("targets", parents=[common, sel])
    sub.add_parser("prepare", parents=[common, src, sel])
    v = sub.add_parser("verify", parents=[common, src, sel])
    v.add_argument("--check-command",
                   default=os.environ.get("META_CX_CHECK_COMMAND")
                   or DEFAULT_CHECK_COMMAND)
    sub.add_parser("publish", parents=[common, src, sel])
    r = sub.add_parser("run", parents=[common, src, sel])
    r.add_argument("--check-command",
                   default=os.environ.get("META_CX_CHECK_COMMAND")
                   or DEFAULT_CHECK_COMMAND)
    return parser


PHASES = {
    "resolve-source": ["probe", "resolve_source"],
    "targets": ["probe", "select_targets"],
    "prepare": ["probe", "resolve_source", "select_targets", "load_facts",
                "prepare"],
    "verify": ["probe", "resolve_source", "select_targets", "load_facts",
               "prepare", "verify"],
    "publish": ["probe", "resolve_source", "select_targets", "load_facts",
                "prepare", "verify", "publish"],
    "run": ["probe", "resolve_source", "select_targets", "load_facts",
            "prepare", "verify", "publish"],
}


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not hasattr(args, "check_command"):
        args.check_command = (os.environ.get("META_CX_CHECK_COMMAND")
                              or DEFAULT_CHECK_COMMAND)
    for spec in getattr(args, "decision", []):
        release, _, value = spec.partition("=")
        if value not in ("backport", "skip") or not release:
            print(f"backport: invalid --decision {spec!r}; expected "
                  "REL=backport|skip", file=sys.stderr)
            return 2
    for spec in getattr(args, "adaptation", []):
        release, sep, path = spec.partition("=")
        if not release or not sep or not path.strip():
            print(f"backport: invalid --adaptation {spec!r}; expected "
                  "REL=<patch-file>", file=sys.stderr)
            return 2
    for spec in getattr(args, "renderer_prerequisite", []):
        release, sep, path = spec.partition("=")
        if not release or not sep or not path.strip():
            print(f"backport: invalid --renderer-prerequisite {spec!r}; "
                  "expected REL=<patch-file>", file=sys.stderr)
            return 2
    engine = Backport(args)
    code = engine.execute(PHASES[args.command])
    json.dump(engine.report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
