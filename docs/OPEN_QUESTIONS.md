# Open Questions for Mentor Review

Each question includes the context, the options I considered, and my current
lean. The goal is to settle the boundary between the Minder server and the
local tool before we extract shared code.

## A. Code ownership and package boundary

### A1. Where should the shared remediation code live?

**Context.** The local tool is a separate Go module, so it cannot import
Minder's `internal/` packages. The prototype mirrors what I would extract.

**Options.**

1. `pkg/remediation` — public, importable, clearly shared.
2. `internal/engine/actions/remediate` with an exported facade — smaller diff
   now, but the local tool cannot use it.
3. Keep the local tool as a fork/vendored copy with a pinned commit.

**My lean:** `pkg/remediation`, introduced as pure types first with no behavior
change. It is the only option that actually removes duplication.

**Question:** Is the maintainer team comfortable with a public `pkg/`
surface for remediation, even if it is marked unstable for a few releases?

### A2. Should `engif.Action` expose `Render` and `Apply`?

**Context.** Today the action interface is `Do(ctx, cmd, entity, evalResult)`.
A render/apply split is what makes preview possible.

**Options.**

1. Change the interface to `Render` + `Apply` (bigger, cleaner).
2. Keep `Do` and split internally per action type (smaller, less uniform).
3. Add an optional `Previewer` interface that actions may implement.

**My lean:** option 3 first. It gives preview without forcing every action to
change at once, and `Do` can call `Render`+`Apply` internally.

**Question:** Do you prefer a clean interface change now, or an incremental
optional interface?

### A3. Who owns the side effects: the shared package or the adapter?

**Context.** The server needs dry-run, remediation status, PR numbers, and
provider credentials. The local tool needs interactive confirmation and its own
token.

**My lean:** the shared package owns "given this action, do this API call /
push this branch"; the adapter owns "which credentials, whether to dry-run, and
what to record". `Executor` takes an already-authenticated client or forge.

**Question:** Does that split match how you would want the server to keep its
audit trail?

## B. Product scope

### B1. One rule on one entity, or a whole profile?

**Context.** Evaluation results are per rule and per entity. The prototype
plans one rule. `Plan` already holds a list, so batching is additive.

**Options.**

1. One rule + one entity (current).
2. `plan --all` over a directory of results keyed by rule.
3. Server-driven batch: the server sends a list of pending remediations.

**My lean:** start with 1, design the JSON plan so 2/3 are easy. Option 3 is
probably the real long-term answer, since the server already knows what failed.

**Question:** Is profile-level remediation expected in the first release, or is
per-rule acceptable?

### B2. Separate binary or `minder remediate`?

**Context.** The prototype is `cmd/minder-remediator`. Users already have
`minder` and `minder auth login`.

**My lean:** ship the prototype as a separate binary to iterate, then move it
under `cmd/cli/app/remediate` once the shared package is stable. Reusing the
existing login is a strong argument for the subcommand.

**Question:** Would you accept a new binary in the Minder repo, or must it be a
subcommand from day one?

### B3. Which remediation types are required for v1?

**My lean:** REST + `minder.content` + `minder.delete`. They cover most rules
and exercise both execution paths.

**Question:** Is `minder.yq.evaluate` or `replace_tags_with_sha` a hard
requirement for the first user-facing release? `yq` in particular needs a YAML
patch engine and selector semantics.

## C. Credentials and security

### C1. Fine-grained PAT vs. GitHub App installation token?

**Context.** The point of the tool is to reduce blast radius. A PAT is easy but
long-lived. An App installation token is short-lived but requires an App.

**Options.**

1. PAT only (current).
2. PAT + App installation token (`--app-id`/`--private-key`).
3. Device flow so the tool obtains a short-lived user token.

**My lean:** PAT first, device flow second, App token if enterprises ask. The
`Executor` already takes a token, so this is a credential-provider change, not
a rewrite.

**Question:** Which credential story do you want to document publicly?

### C2. Should `apply` refuse absolute REST endpoints?

**Context.** Relative endpoints clearly target the provider API. An absolute
endpoint can send the user's token anywhere.

**Options.**

1. Always allow, because rule types may target non-GitHub APIs.
2. Require `--allow-absolute` for absolute URLs.
3. Allowlist hosts per provider.

**Resolved in the prototype:** option 2. `plan` renders every endpoint, but
`apply` refuses a host other than `--api-base` unless `--allow-absolute` is set.
The plan carries a warning so the user sees the mismatch before applying.

**Remaining question:** Do any existing rule types rely on absolute endpoints?
If yes, an allowlist (option 3) is a better long-term answer than a single
global override.

### C3. How should an existing branch with no PR be handled?

**Context.** Minder generates a deterministic branch name. If the branch exists
but the PR was closed, pushing again fails.

**Options.**

1. Abort and ask the user to delete the branch (current).
2. Force-push the branch.
3. Update the branch if it only contains our commits, otherwise abort.

**My lean:** 3 eventually, 1 for now. Force-pushing over a human's changes is
the dangerous case.

**Question:** Does the server already have a convention for stale remediation
branches?

### C4. Symlinks and repository escapes

**Context.** `go-git` gives us a worktree, but a symlink inside the repo can
point outside it. Writing through it could escape the clone.

**Resolved in the prototype:** changes whose parent path resolves through a
symlink are rejected, delete expansion never follows symlinks, and directory
targets are refused.

**Question:** Is that consistent with how the server's current checkout
behaves?

## D. Behavior parity

### D1. REST body serialization

**Context.** Minder unmarshals the rendered body into a map and re-serializes
it. The prototype sends the rendered string as-is and only validates JSON.

**My lean:** send as-is. JSON semantics are identical; it preserves formatting
that authors may care about. But exact byte-for-byte parity would require the
round-trip.

**Question:** Does any server logic depend on the re-serialized form?

### D2. Header support in REST remediations

**Context.** The prototype supports a `headers` list on `RestType`; current
Minder REST remediation does not render headers.

**My lean:** keep it, but confirm whether it should be upstreamed or kept
local. It is useful for APIs that need an `Accept` or version header.

**Question:** Is adding `headers` to `RestType` an acceptable proto change, or
should we keep the tool limited to what the server supports?

### D3. Remediation metadata and cool-off

**Context.** The server records remediation status and avoids re-running too
often. The local tool is stateless.

**My lean:** stay stateless. Idempotency comes from "existing PR" and "no
diff", not from server state. A `--record` mode could post status back later.

**Question:** Do you want the local tool to report results back to the server,
or is it purely a client-side action?

## E. Testing and rollout

### E1. Golden plans across server and local tool

**My lean:** add fixtures that both the server adapter and the local engine
render, then diff. This is the cheapest way to prevent drift during extraction.

**Question:** Is there an existing fixture format in the engine tests we should
reuse?

### E2. Rollout

**My lean:** behind a feature flag in the server for the adapter swap, with the
local tool shipped separately. Run both on a test org for a release.

**Question:** What is the acceptance bar for switching the server to the shared
implementation — parity tests only, or a production bake period?

## F. Immediate asks

If we only settle three things this week:

1. **A1/A2:** `pkg/remediation` + optional `Previewer` interface — approve or
   redirect.
2. **B2:** separate binary vs. `minder remediate` for the first PR.
3. **C2:** whether absolute REST endpoints need a gate.

Everything else can be decided while the extraction is in review.
