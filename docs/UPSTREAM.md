# Upstream Integration Plan

How the prototype becomes one implementation shared by the Minder server and
`minder-remediator`.

## Current state in Minder

Each remediation type lives under `internal/engine/actions/remediate/`:

```text
internal/engine/actions/remediate/
├── remediate.go          # factory: type -> RemediateAction
├── rest/
│   ├── rest.go           # RestRemediate: Do()
│   └── ...
├── pull_request/
│   ├── pull_request.go   # PullRequestRemediate: Do()
│   ├── branch.go         # branch naming + push helpers
│   ├── pull_request_methods.go
│   ├── types_content.go  # minder.content
│   └── types_delete.go   # minder.delete
├── replace_tags_with_sha/
├── yq/
└── ...
```

The `action`/`alert` interfaces are defined in `internal/engine/actions/`. The
engine calls `Do(ctx, cmd, entity, evalResult)` and the implementation renders
templates, mutates the provider, and updates remediation status in one shot.

This couples three things that the local tool needs to separate:

1. **Rendering** — template + input -> concrete change.
2. **Execution** — concrete change -> API call / branch / PR.
3. **Bookkeeping** — remediation status, PR number, cool-off.

## Target state

```text
pkg/remediation/            # new, importable, side-effect free where possible
├── action.go               # Action, Plan, Result
├── input.go                # Input, Entity, TemplateData
├── template.go             # bounded template rendering
├── rest/
│   ├── render.go           # Renderer
│   └── execute.go          # Executor
└── pullrequest/
    ├── render.go           # Renderer: content + delete
    ├── execute.go          # Executor: clone/commit/push
    ├── branch.go           # shared branch naming
    └── forge.go            # Forge interface
```

`internal/engine/actions/remediate/*` becomes thin adapters:

```go
func (r *Remediator) Do(ctx context.Context, cmd *proto.CmdContext, ...) error {
    in := remediation.InputFromEntity(...)
    action, err := r.renderer.Render(ctx, in)
    if err != nil {
        return err
    }
    if r.settings.DryRun {
        return r.recordPlan(ctx, action)
    }
    result, err := r.executor.Apply(ctx, action)
    ...
    return r.updateRemediationStatus(ctx, result)
}
```

The server keeps provider selection, credentials, dry-run settings, and status
updates. The shared package keeps the logic that both callers need to agree on.

## Why `pkg/` and not `internal/`

The local tool is a separate module. It cannot import Minder's `internal/`
packages. Anything we want to share must live under `pkg/`. The prototype
already mirrors the intended layout so the move is mostly a copy plus import
updates.

If the team prefers to keep the package internal until it stabilizes, the local
tool can vendor a pinned commit or use a `replace` directive. But a public
`pkg/remediation` is the cleaner long-term answer.

## Step-by-step migration

### Step 1: add pure types (no behavior change)

- Add `pkg/remediation/action.go`, `input.go`, `engine.go`.
- Add `pkg/remediation/template.go` with the same limits as
  `internal/engine/actions/remediate/rest` and `pull_request`.
- No existing code imports the package yet. This is a safe, reviewable PR.

### Step 2: move REST rendering

- Extract request construction from `rest.RestRemediate.Do` into
  `pkg/remediation/rest.Render`.
- Keep the existing HTTP call in the server adapter at first; call `Render` and
  then execute the returned request with the old client.
- Add tests that assert the rendered method, URL, headers, and body for the
  same fixtures used today.

### Step 3: move PR file construction

- Extract template rendering, path checks, mode parsing, and content/delete
  validation from `pull_request/types_content.go` and `types_delete.go`.
- Keep branch naming and push in the server adapter initially, but move
  `branchBaseName`/`sanitizeBranchName` into `pkg/remediation/pullrequest` so
  both callers produce the same branch. This matters: if the names diverge, the
  server and the local tool open two PRs for the same rule.
- Add golden tests for branch names and rendered file changes.

### Step 4: move PR execution

- Extract clone/branch/commit/push into `pkg/remediation/pullrequest.Execute`
  with a `Forge` interface for PR lookup and creation.
- The server supplies a GitHub forge backed by its App token; the local tool
  supplies one backed by the user's PAT.
- Preserve the server's existing behavior: dry-run does not push, existing PR
  handling returns the PR number, and errors are wrapped with context.

### Step 5: switch adapters, delete dead code

- `internal/engine/actions/remediate/rest` and `pull_request` call the shared
  package.
- Delete duplicated helpers only after the shared tests cover them.
- Run the engine integration tests (`internal/engine`) to confirm behavior.

### Step 6: expose the local entry point

Options, in rough order of preference:

1. **`minder remediate` subcommand** in `cmd/cli`. Users already have `minder`
   installed, and the command can reuse existing auth (`minder auth login`) to
   get a token.
2. **Separate `minder-remediator` binary** in `cmd/`. Simplest to iterate on,
   but adds another install path.
3. **Library** under `pkg/remediation` that third parties can embed. Already
   true once steps 1–4 land.

The prototype implements option 2 so it can move independently. Wiring it into
`cmd/cli` later is a thin wrapper around the same `internal/engine` factory.

## Compatibility checklist

These behaviors must not change when the refactor lands:

- [ ] REST default method is `PATCH`.
- [ ] REST endpoint templates are resolved against
      `https://api.github.com` when relative.
- [ ] Rendered REST bodies must be valid JSON.
- [ ] PR default method is `minder.content`.
- [ ] Branch name is `minder_<rule>_<title>`, lowercased, spaces -> `_`, then
      sanitized.
- [ ] Title limit 256, body limit 5120, path limit 200, content limit 5120.
- [ ] `minder.content` only supports `replace`.
- [ ] `minder.delete` only supports `glob`.
- [ ] Missing files during delete are skipped, not fatal.
- [ ] An existing open PR for the branch is returned, not duplicated.
- [ ] Dry-run never writes or pushes.

## Testing the shared package

- Unit tests for renderers and template limits.
- Golden JSON plans consumed by both server and local tool.
- Integration test with a local bare remote for the Git path.
- A fake forge for PR creation; a recorded GitHub fixture for the real client.
- A CI job that runs the same golden plans through the server adapter and the
  local engine and diffs the results.

## Risks

| Risk | Mitigation |
| --- | --- |
| Behavior drift during extraction | Golden plans; move code, don't rewrite it |
| Server needs internal state the pure package lacks | Pass it in `Input`; keep status updates in the adapter |
| Provider-specific auth differs | Keep auth in the adapter; `Executor` accepts an authenticated client |
| Branch-name divergence | Single shared function, tested against current server behavior |
| `pkg/` API churn | Start with the smallest types; mark unstable in doc comments |

## Suggested PR sequence

1. `pkg/remediation`: types + template helpers + tests.
2. `pkg/remediation/rest`: renderer + tests; server adapter uses it.
3. `pkg/remediation/pullrequest`: renderer + branch naming + tests; server
   adapter uses it.
4. `pkg/remediation/pullrequest`: executor + forge interface + tests.
5. `cmd/cli`: `minder remediate` wiring, docs, and end-to-end test.

Each PR is independently mergeable and keeps the server working.
