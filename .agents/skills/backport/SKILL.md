---
name: backport
description: Backport a commit or merged pull request from the development branch to Yocto release branches of this meta-cyclonedx layer repository. Use whenever asked to backport something ("backport this commit", "backport <sha>", "port PR 179 to scarthgap", "also ship this to the LTS branches"), or to check which release branches a change should reach. Can also be invoked explicitly via the /backport skill command. Runs the deterministic engine in scripts/backport.py; the engine does all git and GitHub mechanics, the workflow below frames it.
---

# Backporting to Yocto release branches

This repository develops on `main` and keeps release branches
(`scarthgap`, `wrynose`, …) current by **cherry-picking** merged changes
onto per-release branches and opening **one PR per release branch**
(ADR-0013). The shared renderer `lib/meta_cyclonedx.py` stays
byte-identical on every branch (ADR-0014); all release-specific content
lives in the BitBake adapter and must win any conflict (ADR-0013).

Everything mechanical lives in `scripts/backport.py` (stdlib Python).
Call its subcommands; each prints one JSON report on stdout and exits
`0` complete, `1` incomplete/awaiting a decision, `2` stopped. Read the
report and relay it; never re-implement its git steps by hand.

## Workflow

1. **Identify the source.** A commit on development, or a merged pull
   request (`#179` / `pull/179`). Resolve it first to see what it is
   and whether it is eligible:

   ```
   python3 scripts/backport.py resolve-source --source <sha|#179>
   ```

   Unmerged PRs and commits that are not on freshly fetched development
   history stop here (exit 2) with an explanation — relay it. Do not
   work around the stop by pointing at feature branches or local state.

   What a pull request *landed* is what gets backported, decided by
   development history and content, never by how wide a range looks:
   a merge commit whose net diff over its first parent equals its
   branch's cumulative diff contributes nothing of its own, so the
   branch commits are the source; where they differ the merge
   *contributed*, and its net content lands as one commit whose
   provenance names the commits it collapses (`Collapsed-commit:` lines) -
   the branch commits are never replayed underneath it, which is what
   keeps content the merge rejected out of the release branch. A
   single-parent landed tip is the `N` most recent commits ending at it
   (`N` = the pull request's commit count) only when they are
   contiguous and each subject matches the commit it stands for;
   otherwise the run stops instead of guessing a wider range. A squash
   merge is the case where `N` commits were reviewed and one landed:
   that one commit is the source and the reviewed commits stay in the
   provenance.

2. **Determine targets.** The engine reads the live Yocto Project
   current release table (never a remembered branch list) and maps
   Active Development to the development branch; supported Stable and
   LTS series are the default targets. The page's *Current Release
   Series* table alone decides what is supported; the "Previous Release
   Series" table next to it never contributes targets on its own, and a
   run that cannot read the current section stops instead of filling in
   targets from the old one:

   ```
   python3 scripts/backport.py targets
   ```

   - `--target <release>` (repeatable) restricts the run to what the
     user asked for. Every series left out comes back under `excluded`
     with its reason: relay that list, and never widen a restricted
     request on your own. Naming Active Development as a target is
     answered the same way - it is the source branch, not a backport
     target.
   - An end-of-life series is a target only with `--include-eol
     <release>`, and only after the user asked for it. It stays
     end-of-life: its `status_text` keeps saying EOL, so report it as
     best-effort support for an out-of-support series, never as a
     currently supported release. A series the live page lists only
     under *Previous Release Series* resolves from there when
     `--include-eol` names it - same rule, same real EOL status, and
     named bare it comes back excluded with the flag that would request
     it. A codename the page lists nowhere is `missing`.
   - A release that already has the change comes back as
     `decision: "already-backported"` with `equivalence.evidence`
     naming the one thing that was compared: the content of every path
     the change touches, byte for byte, between the fetched release tip
     and the source's result. Nothing is committed or pushed for it -
     relay the evidence and leave the branch alone. A squash backport -
     identical content under different commit ids - is already
     backported. Nothing else is equivalence: no patch-ids, no line
     matching, no reasoning about how the change arrived. Where the
     blobs differ, `prepare` simply runs and git answers, and there are
     exactly two honest outcomes: a cherry-pick that comes back empty
     is `already_applied` and is reported with that pick as its
     evidence (never as a conflict - an empty patch has nothing to
     resolve), and a cherry-pick that conflicts stops there so a human
     can resolve it. Either way the branch is left alone; a source
     commit that picked empty while others landed is listed under
     `already_applied`, and when *every* source commit picks empty the
     run reports `already-backported` with that evidence and leaves no
     branch behind.
   - A series the table lists but the maintained remote has no branch
     for is reported under `missing` and skipped; the other targets
     are still processed and reported. Never create a release branch.
   - If the table is unreachable or uninterpretable the engine stops.
     Report that; do not proceed with a guessed target list.

3. **Prepare** (fetch release tips, isolated worktrees under
   `.backport/`, `git cherry-pick -x` with provenance and a `+semver:`
   trailer):

   ```
   python3 scripts/backport.py prepare --source <src> [--target R]... \
       [--include-eol R]... [--layer-facts layer-facts.json]
   ```

   A target that cannot support the change comes back
   `awaiting-decision` (step 4); nothing is created for it.

   Re-running `prepare` (or `verify`/`publish`/`run`, which each start
   from `prepare`) on the same source continues the branches a run
   *recorded*, and only those. When a target reaches `prepared` the
   engine writes `.backport/run-<short-source>-<release>.json` (that
   directory is gitignored) recording the state the run itself caused:
   the source oids, the pull request, the release, the release tip it
   fetched, the decision, the identity of the `--adaptation` patch, the
   branch and its commit, the facts file and which releases had a
   declared gap. A branch is this run's prepared work **only if** every
   one of those fields matches this invocation and the branch tip is the
   recorded commit - the cherry-pick provenance lines are checked again
   as a belt for the braces. Anything else - a branch that exists with
   no record, a record whose base is not the tip fetched now, a
   different decision, an adaptation that was not declared, a branch
   with a commit added on top, a backport left half-applied by a run
   that died mid-pick - is refused as "not this run's work" and nothing
   publishes for it; the engine never guesses ownership from commit
   subjects, patch contents or ancestry, and never overwrites the
   branch. A reused branch is picked up where it left off, not rebuilt
   and not duplicated, and its worktree is reused only while it is still
   the clean checkout of exactly that branch. Reuse continues the work,
   never a verdict: the dependency gap is re-checked against what the
   branch holds now and the ADR-0013 defaults check runs again on it, so
   a release whose adaptation resolves nothing stays blocked and a
   release blocked by a gap cannot be unblocked by a rerun that forgot
   `--layer-facts` (it is reported `incomplete` with "facts not supplied
   on the rerun"). That is what makes the documented `prepare` →
   `verify` → `publish` sequence, a `--decision` re-invoke and a resume
   after a pause work without clearing the work first.

4. **Assess what a release cannot support.** A feature can depend on
   something this repository does not provide - an upstream-layer
   variable, class, recipe or python function. The engine reads the
   change's own lines for such references (`dependencies.requirements`),
   and when an adapted branch is re-checked the requirement is looked for in
   the **whole tree the branch builds** - a reference the adaptation moved
   into a new file is still one the release must provide, so the gap stays
   open. It cannot see the other layers, so availability is *declared*,
   never guessed: write a JSON facts file stating what each release's
   layer revisions do and do not provide and pass it with
   `--layer-facts <file>` (env `META_CX_LAYER_FACTS`):

   ```json
   {"releases": {"scarthgap": {
       "layer-revisions": {"openembedded-core": "kirkstone-4.0.22"},
       "missing": [{"name": "SOME_VARIABLE",
                    "provided-by": "oe-core >= 6.0",
                    "fallback": "SOME_VARIABLE ??= \"\"",
                    "note": "checked against the scarthgap revision"}]}}}
   ```

   ```
   python3 scripts/backport.py prepare --source <src> \
       --layer-facts layer-facts.json
   ```

   - Fill the file in from that release's real layer revisions (its
     pinned `openembedded-core` and other layers, its documentation, a
     build workspace). Never write a guess into it: a release you did
     not declare is reported as unverified in `dependencies.coverage`
     and gets **no** obstacle, and a declared gap the change never
     uses is not an obstacle either.
   - A release the change cannot be built on comes back
     `decision: "awaiting-decision"` with an `assessment`: the obstacle
     with `path:line` evidence for what is missing where, `effort`,
     `changes`, `tests`, `risks`, `burden` and a `recommendation`.
     Nothing was branched or committed for it, the run reports
     `incomplete` (exit 1), and every other target keeps going. Relay
     the assessment release by release and ask.
   - Never decide it automatically. Backporting-or-skipping a release,
     dropping a feature from a supported branch, and any edit that
     would change that release's defaults are the maintainer's calls;
     the `recommendation` is advice, not an answer.
   - With the answer, re-invoke for **that release only**
     (`--target <release>`) - the branches the first run prepared are
     already there and would be refused:

     ```
     python3 scripts/backport.py run --source <src> --target scarthgap \
         --layer-facts layer-facts.json \
         --decision scarthgap=backport --adaptation scarthgap=adapt.patch
     ```

     `--decision <release>=backport` needs the release-specific
     adaptation as a patch you author against that release's tip
     (`--adaptation <release>=<file.patch>`), typically a fallback that
     leaves the release defaults alone. It lands as its own commit, so
     the requested change and the adaptation stay distinguishable, and
     the run verifies renderer parity, the checks, and that no
     release-local setting was rewritten (the
     `release-local-defaults` check). Without the patch the engine
     reports the missing adaptation and creates nothing - do not
     invent the intent it should have guessed.
   - `--decision <release>=skip` leaves the feature unexposed in the
     BitBake adapter: no adapter wiring, no feature commit. The shared
     renderer is still synchronised to byte identity with development as
     the branch's only commit, and renderer code that stays unused
     there is fine (ADR-0014). If that sync would need renderer commits
     beyond the requested one - or the release's renderer already equals
     development's only because such development-only commits put it
     there, so publishing it means publishing imported scope - the target
     is reported `incomplete` with nothing created until step 5's
     `--approve-renderer-scope` says the extra scope is wanted - that is
     shared work, never a release-only renderer edit. A `skip` decides the *feature* only: where a shared
     prerequisite is still unmerged, the skipped release is `paused`
     like every other affected target, because its renderer sync is the
     part that waits for the shared work.
   - An `--adaptation` patch is the release-specific work the decision
     approved. Given for a release with no declared gap and no
     `--decision REL=backport`, it is scope nobody asked for: the engine
     reports it and commits nothing, rather than quietly landing an
     unrelated patch on a release branch.

5. **Resolve shared renderer parity (ADR-0014).** The renderer
   `lib/meta_cyclonedx.py` is byte-identical on `main` and every release
   branch, so parity can only ever come *from development* - never from an
   edit on the release branch. When the requested change alone does not
   reach the development bytes, the report names the development-only
   renderer commits in between under
   `renderer.dev_only_commits` (`id` + `subject`) and creates nothing for
   that release. Whether parity exists is that content comparison and
   never a patch-id looked for in the branch's history: the bytes at the
   fetched release tip decide it, and on a branch that already synced, the
   bytes its sync commit left together with the bytes the release had
   before it - a sync whose content was later reverted or conflicted is
   not parity, and neither is a pick that produced a different file.

   - Those commits are **scope beyond what was asked for**. Relay them -
     subject by subject - and ask. Only with an explicit yes re-invoke for
     that release with `--approve-renderer-scope`; the engine then takes the
     renderer from development and lands it as its own
     `Sync the shared renderer with development` commit that lists what it
     imports, so the extra scope stays reviewable and the release defaults
     are untouched.
   - Without that answer the release stays `incomplete` with nothing
     created - no branch, no worktree, no commit. Never "fix" parity by
     editing the renderer onto a release branch, and never publish a branch
     whose `renderer.identical` is false.
   - Where the branch's renderer already is what development has - the
     usual case, and the case for a release-specific **adapter** change -
     there is nothing to resolve: no flag, no extra commit, parity verified
     as usual.
   - If the renderer behaviour a release needs does not exist on
     development at all, that is a shared prerequisite of its own: see
     *Shared prerequisites and pause/resume* below.

6. **Verify** (check command + renderer byte-identity against the
   fetched development tip):

   ```
   python3 scripts/backport.py verify --source <src> [...] \
       [--acceptance-command '<kas build ...>']
   ```

   Failed checks - the repository check or an acceptance build that was
   actually run - mean the run is **not** complete and nothing is
   published for that release: report the failing check output and stop.
   A check that *executed* no test is reported `not-run`, not `passed`:
   the entries carry `executed`/`skipped` counts read out of the
   command's own output, because a suite that deselects or skips
   everything exits clean without having checked anything. That evidence
   rule is exactly as wide as the command's own shape: a **pytest-shaped**
   check - the command names a test file, module or selector, which the
   default `python3 -m pytest -q tests/functional` always does, or the
   output names pytest - must show cases ran, so exit 5 or an output that
   collects nothing is `not-run`, and so is an exit 0 that collected
   nothing: the file it asked for did not exist, which is not a pass. A
   check with no pytest shape at all (a plain `make check`, a script)
   keeps exit-status semantics - a clean exit is `passed` however little
   its output says - because inventing a collection protocol it never
   promised would make a working check report a failure. A `not-run`
   for which a command *was* given (your `--acceptance-command` that
   collected nothing) blocks publishing like a failure; the default
   acceptance `not-run` - no command, with its stated reason - is the
   only not-run a publication may carry. Pass `--acceptance-command`
   (env `META_CX_ACCEPTANCE_COMMAND`) when the workspace and runners
   for them are really there, and then the report carries their real
   result. Never imply they passed.

7. **Publish** (non-force push of the prepared `backport/<short>-<release>`
   branches, then `gh pr create --base <release>` per published branch):

   ```
   python3 scripts/backport.py publish --source <src> [...]
   ```

   Publishing creates the ref and never moves one - atomically. The
   engine looks at the remote first and, when `backport/<short>-<release>`
   already exists there, reports `push.result: "failed"` with the remote
   tip it found and publishes nothing; a lookup that itself fails is
   never read as permission to push. The push then goes out under a
   create-only `--force-with-lease`: it succeeds only while the ref is
   still absent, so a branch created by someone else *between the lookup
   and the push* comes back refused and reported with the remote tip,
   never fast-forwarded. What it pushes is the verified commit itself
   (`<commit>:refs/heads/<branch>`), not the local branch ref, so a
   branch that moved since `verify` cannot be published by accident.
   The push goes to the maintained remote the engine *chose*: an
   explicit `--remote <name>` (env `META_CX_REMOTE`) wins, else the
   remote whose URL is `iris-GmbH/meta-cyclonedx`, else `upstream`, else
   `origin`; `remote` in the report names it and why. Remote
   configuration is only ever read.

   Or run the whole chain at once: `python3 scripts/backport.py run
   --source <src> [flags]`.

8. **Report per release:** branch name, commit, provenance line,
   renderer-parity evidence, check results, pushed ref, PR URL — or the
   honest reason each item is absent. A release that was assessed gets
   its obstacle, effort, risks, burden and recommendation, plus the
   decision that was given for it. A permission-denied push or PR is
   non-fatal: the local branch and commit are kept. For a denied push,
   relay `push.manual_command` verbatim: it pushes the verified commit to
   the chosen remote with a create-only lease and works without checking
   out the branch. For a denied PR, report that the branch was pushed but
   the user must open the PR.

## Flags that carry a decision, never a guess

- `--target` / `--include-eol` express what the user asked for; never
  widen them silently.
- `--decision REL=backport|skip` records exactly the user's answer —
  ask, never guess, when a target is not straightforwardly applicable.
- `--layer-facts <json>` is the only channel for upstream-layer
  availability: fill it in per release from that release's revisions,
  and treat an undeclared release as "no known obstacle", never as
  verified. `--adaptation REL=<patch>` carries the release-specific
  work the user approved, as its own reviewable commit.
- `--approve-renderer-scope` is the maintainer's approval to import
  development-only renderer commits (`renderer.dev_only_commits`) into the
  backported branches. It widens the release scope beyond the requested
  change, so it is never the agent's call and never implied by a
  `--decision`. It is needed exactly when this run would put renderer
  bytes on a branch that development's own content does not warrant -
  bytes the branch does not already hold.
- `--remote <name>` (env `META_CX_REMOTE`) names the maintained remote to
  fetch and publish through. Use it whenever `origin` is not the shared
  repository; the engine never adds, renames or re-points a remote.
- `--acceptance-command <cmd>` (env `META_CX_ACCEPTANCE_COMMAND`) is the
  only way acceptance builds can be anything but `not-run`.
- `--renderer-prerequisite REL=<patch>` declares that REL's backport needs
  new shared renderer behaviour: the patch lands on a development-based
  prerequisite branch and REL is paused until it is merged.
  `--resume-prerequisite <branch|sha>` names that prerequisite when the run
  continues, and the engine verifies the merge before it does.

## Shared prerequisites and pause/resume

Sometimes the renderer behaviour a release needs does not exist on
development at all - no `dev_only_commits` list can help, only new shared
code or an interface change can. That is a **prerequisite**, and it goes to
development first (ADR-0014); the release branches never lead development
and never get a release-only renderer edit.

1. Author the shared change as a patch **against development** (a diff from
   the fetched development tip). Keep the adapter wiring out of it - that
   part is `--adaptation` work of its own. An `--adaptation` patch that
   edits the renderer is refused before anything is created; split it.
2. Prepare it:

   ```
   python3 scripts/backport.py run --source <src> --target scarthgap \
       --renderer-prerequisite scarthgap=shared-renderer.patch
   ```

   The engine cuts `backport/<short>-renderer` from the **fetched**
   development tip in a worktree of its own under `.backport/`, commits the
   shared change there saying which releases need it and why, and runs the
   check command on it - reported under `prerequisite.checks`, alongside
   `branch`, `worktree`, `commit`, `merged: false`, `blocking` and `resume`.
   It stays a **local** branch: publishing it and opening the PR against the
   development branch is the maintainer's call, so relay the branch and
   commit and ask for it. Re-running the same command is safe: an existing
   prerequisite branch is never rebuilt or moved.
3. Every release the flag names comes back `decision: "paused"` - no
   branch, no worktree, no commit - and the run is `paused` (exit 1). Other
   releases keep going. Report a paused release as waiting for shared work,
   never as done, and never as a release whose renderer was fixed locally.
4. After the merge, resume **one release at a time** - the other releases'
   branches exist, and one release at a time keeps each branch's report
   readable. Use the source you started with: for a pull request that is
   `#<n>`, since naming one commit of it would resume only that commit:

   ```
   python3 scripts/backport.py run --source '#179' --target scarthgap \
       --decision scarthgap=backport --adaptation scarthgap=adapt.patch \
       --resume-prerequisite backport/<short>-renderer
   ```

   `--resume-prerequisite` names the prerequisite branch (or its commit) and
   makes the resume deterministic. The engine refetches development and only
   continues when that commit is an **ancestor of the fetched development
   tip** - a squash or a rebase that dropped it is not "merged", and the
   release stays paused with the reason. Once merged, the renderer the
   release needs is taken from development as its own sync commit; the merged
   prerequisite is the only extra scope, so it needs no separate
   `--approve-renderer-scope` - unrelated renderer commits in between still
   do.

## Safety rails (hard rules)

- Never force-push, never push to a release branch, never create or
  delete a release branch, never overwrite an existing branch or
  worktree — the engine refuses; so must you. An existing branch on the
  remote is never advanced either: publishing only ever creates a ref.
- Never edit `lib/meta_cyclonedx.py` on a release branch; fix the
  renderer on development and re-backport, and never publish a release
  whose shared prerequisite has not been verified as merged into
  development.
- Never publish anything whose checks failed, whose cherry-pick
  conflicted, or whose renderer differs from the development tip.
- Existing branches, worktrees and uncommitted changes belong to
  other people; a run must leave them byte-for-byte as found.
- Injection seams for testing only (`--repo`, `--release-table`,
  `--check-command`, `--layer-facts`): never use them to route a real
  backport at a substitute source of truth, and never let a facts file
  state anything you did not check.
- Never publish a release whose dependency obstacle was never decided,
  and never let an adaptation redefine what that release ships by
  default (ADR-0013).
- Anything the straightforward path cannot handle (conflicts,
  equivalence ambiguity, a renderer sync that needs unapproved shared
  work): stop and report; propose manual resolution rather than
  guessing.
