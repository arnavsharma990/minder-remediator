# Local Remediation: Design Document

Status: prototype + draft for mentor review
Author: Arnav Sharma
Related: Minder `internal/engine/actions/remediate/`, `mindev ruletype test`

## 1. Problem

Minder evaluates an entity against a rule type. When the rule fails, the
remediation action runs inside the Minder server:

- `rest` calls an API with Minder's provider credentials.
- `pull_request` clones the repository, commits, pushes, and opens a PR with
  Minder's GitHub App token.
- `gh_branch_protection` changes branch protection with the same token.

This model is convenient but has three costs:

1. **Credential blast radius.** A GitHub App installation token is scoped to an
   installation, not to one repository or one change. A compromised server can
   affect every installed repository.
2. **No preview.** The user sees the result only after the change is made.
3. **Slow feedback for rule authors.** A new remediation type or template must
   ship in the server before it can be tried against a real repository.

A local remediator moves the execution step to the user's environment. The
server remains the policy and evaluation control plane; the user decides when
and where to apply the fix.

## 2. Goals and non-goals

### Goals

- Render a remediation without side effects so users can review it.
- Apply the same remediation with the user's own, narrowly scoped credentials.
- Reuse Minder rule types, profiles, template context, and branch naming.
- Start with the two highest-value paths: REST calls and pull requests.
- Make the render/apply split reusable by the Minder server.
- Be scriptable (JSON output, clear exit codes) and usable interactively.

### Non-goals for the first version

- Re-implement the rule evaluation engine. The tool consumes an evaluation
  result; it does not run Rego/JQ/vulncheck.
- Replace the Minder server. Scheduling, history, policy distribution, and
  multi-tenant auth stay in the server.
- Support every provider. GitHub is the first forge; GitLab is a follow-up.
- Build a general-purpose GitOps tool. The scope is Minder remediations.

## 3. Users and scenarios

### Scenario A: Platform engineer previews one fix

A repository fails `secret_scanning`. The engineer runs:

```bash
minder-remediator plan --rule-type secret_scanning.yaml \
  --profile profile.yaml --entity repo.yaml --eval-result result.json
```

They see the exact `PATCH /repos/...` request and decide whether to apply it.

### Scenario B: Security engineer applies in CI

A scheduled CI job evaluates a repository and produces an evaluation result.
The job runs `minder-remediator apply --yes` with a fine-grained token that can
only write to that repository. The token expires after the job.

### Scenario C: Rule author iterates on a PR template

An author changes a `minder.content` template and runs `plan` against a sample
entity. They inspect the rendered file, branch name, and title without pushing
anything.

### Scenario D: Reviewer sees a PR before it exists

A team wants a human approval gate. They run `plan`, attach the JSON plan to a
ticket, and only then run `apply` with a short-lived token.

## 4. Design questions

### 4.1 Ergonomics: one rule on one entity, or a whole profile?

**Decision: one rule on one entity first.**

Reasons:

- Evaluation results are per rule and per entity. A profile-level command needs
  a result per rule; inventing one result for all rules would be wrong.
- A focused plan is easier to review and safer to apply.
- The JSON plan is already a batch primitive: a script can loop over rules and
  collect plans.

The CLI reserves `--profile` and `--rule` for selecting the rule. A future
`plan --all` can accept a directory of evaluation results keyed by rule name and
produce a multi-action plan. The `Plan` type already contains a list of actions,
so the data model does not need to change.

### 4.2 Invocation: interactive CLI or local web server?

**Decision: CLI first, local web preview second.**

The CLI is:

- composable with existing scripts and CI;
- easy to audit (one process, one token, one output);
- free of browser-origin, CSRF, and localhost-binding problems.

A local web server is attractive for the "show me the diff and let me click
Apply" workflow, but it adds a new attack surface: a local HTTP endpoint that
holds a write token. If we build it, it should:

- bind to `127.0.0.1` only;
- generate a random one-time token in the URL;
- never persist the API token;
- keep the same `Render`/`Apply` core, so the web layer is only a view.

The prototype therefore implements the CLI and keeps the core UI-agnostic.

### 4.3 Sharing code with the server

**Decision: extract a pure renderer and a side-effecting executor, then let the
server keep its existing action adapters.**

The current server code mixes both concerns. For example,
`pull_request.Remediator.Do` renders templates, modifies a filesystem, commits,
pushes, and opens a PR in one call. The refactor should be:

```text
internal/engine/actions/remediate/rest
    Do(...) -> pkg/remediation/rest.Render(...) -> Execute(...)

internal/engine/actions/remediate/pull_request
    Do(...) -> pkg/remediation/pullrequest.Render(...) -> Execute(...)
```

The server adapter keeps:

- action settings (`on`, `off`, `dry_run`);
- remediation metadata (PR number);
- database status updates;
- provider selection and server credentials.

The shared package owns:

- template rendering and limits;
- REST request construction;
- PR file-change construction;
- path safety;
- branch naming;
- Git/forge execution primitives.

This keeps the server's public behavior while giving the local tool the same
implementation. Details are in [`UPSTREAM.md`](UPSTREAM.md).

### 4.4 Features: what is critical now vs. later?

**Now:**

- REST calls (the generic escape hatch used by many rule types).
- Pull requests with `minder.content` (the most common file fix).
- Pull requests with `minder.delete` (small, well-defined, and useful for
  cleanup policies).
- Plan/apply, JSON output, confirmation, idempotent PR creation.

**Later:**

- `minder.yq.evaluate`: needs a YAML patch engine and exact/glob/eval-output
  selectors.
- `minder.actions.replace_tags_with_sha`: needs network calls to resolve tags
  and a cache.
- `gh_branch_protection`: needs to read the current protection and merge a JSON
  patch.
- `issue`: useful for alerts, but less critical than PRs and REST.
- GitLab: the forge interface is already abstracted; the REST path works, the
  PR path needs a GitLab implementation.
- Profile-level orchestration and a web preview.

## 5. Architecture

```text
cmd/minder-remediator
        │
        ▼
internal/cli ──────────────┬──────────────────┐
        │                  │                  │
        ▼                  ▼                  ▼
internal/input        internal/engine    internal/preview
        │                  │                  │
        ▼                  ▼                  ▼
 Minder YAML        pkg/remediate        internal/web
                           │                  │
              ┌────────────┴────────────┐     ▼
              ▼                         ▼   embedded UI
      pkg/remediate/rest      pkg/remediate/pullrequest
              │                         │
              ▼                         ▼
        HTTP client              go-git + pkg/forge/github
```

### Plan model

`Plan` is a versioned, JSON-serializable artifact:

```go
type Plan struct {
    SchemaVersion string
    GeneratedAt   time.Time
    RuleType      string
    Rule          string
    Entity        string
    Provider      string
    Actions       []Action
    Warnings      []string
}

type Action struct {
    Kind        Kind        // rest | pull_request | noop
    Summary     string
    REST        *RESTAction
    PullRequest *PRAction
    Warnings    []string
}
```

`RESTAction` contains the final method, URL, headers, and body. `PRAction`
contains the owner/repo, clone URL, base/head branch, title, body, file changes,
and any delete patterns that are resolved at apply time.

Plans contain no credentials. `plan --out` writes one, `apply --plan` reads and
revalidates one, and `serve` serves one from memory. This is the interoperability
point between an untrusted render step and an authorized apply step.

### Render/apply contract

- `Render` must be pure: no network, no writes, no Git. It may read `--repo-dir`
  to expand delete patterns and compute previews.
- `Render` must reject unsafe or ambiguous plans:
  - invalid JSON body;
  - unsafe paths;
  - empty content;
  - empty PR;
  - unsupported method;
  - duplicate paths.
- `Plan.Validate` re-checks all of the above before the first side effect, so a
  hand-edited plan cannot execute a partially valid instruction sequence.
- `Apply` must be idempotent where possible:
  - existing open PR -> return it;
  - no file diff -> skip;
  - delete a missing file -> skip.
- `Apply` must use only credentials passed in by the caller.

## 6. Security model

### Credentials

- Tokens come from `--token`, `GITHUB_TOKEN`, or `GH_TOKEN`.
- The plan never contains a token; `Authorization` is redacted if it appears.
- The user is encouraged to use a fine-grained token scoped to one repository.
- The tool does not write tokens to disk or logs.

### REST

- Relative endpoints are joined to `--api-base`.
- Absolute endpoints are rendered for preview, but apply refuses to send
  credentials to a host other than `--api-base` unless `--allow-absolute` is
  set. The plan carries a warning so the user sees this before applying.
- Only `http` and `https` schemes are accepted.
- Bodies must be valid JSON.
- Headers cannot contain newlines.
- Requests use a 30-second timeout. Redirects follow Go's default policy; a
  future version should consider disabling cross-host redirects for
  credential-bearing requests.

### Pull requests

- Paths must be clean repository-relative paths. Absolute paths, `..`,
  backslashes, colons, and NUL bytes are rejected.
- Delete globs support `**`, cannot escape the repository, skip `.git`, expand
  deterministically, and only delete files.
- File writes and deletes refuse to traverse symlinked parent directories. The
  directory walk does not follow symlinks.
- The tool creates a dedicated `minder_*` branch. If a PR already exists for
  that branch, it does not create a second one.
- The clone is temporary and removed after apply. The tool does not retain a
  working copy.

### Templates

- Go templates are powerful, so the tool uses `missingkey=error` and a size
  limit per field, matching Minder's limits.
- A future version should consider a stricter function allowlist and optional
  template sandboxing.

### Local review UI

The `serve` command is a thin adapter around the same plan:

- `internal/preview` turns a plan into a review model. It redacts
  `Authorization`, builds a safe `curl` command, computes unified line diffs
  against `--repo-dir` when it is available, and caps a single diff at 500 lines.
- `internal/web` embeds a dependency-free HTML/CSS/JS page. It binds only to
  loopback, exchanges a single-use URL token for an `HttpOnly`,
  `SameSite=Strict` cookie, and generates a per-process CSRF token.
- `POST /api/apply` requires both the session cookie and the CSRF header, and
  refuses a second apply. The plan stays in process memory.
- Responses set a strict Content-Security-Policy, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and
  `Cache-Control: no-store`.

The UI is a review surface, not a dashboard: one plan, one decision. It adds no
runtime dependencies and works offline.

### Open security questions

- Should the tool support GitHub App installation tokens (short-lived) in
  addition to PATs?
- Should branch updates force-push an existing Minder branch, or stop and ask
  the user to delete it?
- Should REST requests disable cross-host redirects when credentials are
  attached?

Resolved:

- `apply` refuses absolute REST endpoints outside `--api-base` unless
  `--allow-absolute` is set.
- Symlinked parent directories are rejected for writes and deletes, and the
  delete walk does not follow links.

## 7. Failure modes and idempotency

| Situation | Behavior |
| --- | --- |
| PR already open for the branch | Return the existing PR, skip push |
| Content already matches | Skip the commit and PR |
| Delete target missing | Skip that file |
| Branch exists but no PR | Push fails; error suggests deleting the stale branch |
| REST returns non-2xx | Error includes status and response body |
| Template key missing | Error before any side effect |
| Clone or push fails | Error; temporary directory removed |
| Token missing for PR apply | Error before clone |

The "branch exists but no PR" case is intentionally conservative. Force-pushing
a branch that a human may have modified is riskier than asking the user to
clean it up.

## 8. Compatibility with Minder

The prototype deliberately matches Minder where it matters:

- Rule type and profile YAML are parsed with Minder's public protobuf types.
- Template context names and helpers match Minder.
- Branch naming copies Minder's algorithm, including its sanitization fallback.
- Default REST method is `PATCH` when unspecified.
- Default file mode is `100644`; `100755` is honored.
- Template size limits match the server's limits (title 256, body 5120,
  endpoint 1024, body 5120, path 200, content 5120).
- `minder.content` rejects non-`replace` actions.
- `minder.delete` accepts only glob patterns.
- `gh_branch_protection` renders a merge patch and, at apply time, merges it
  into the current protection settings before sending the update, matching the
  server remediator's read-merge-write behavior.

Known differences:

- The prototype sends the rendered REST body as-is; Minder unmarshals it into a
  map and re-serializes it. The JSON semantics are the same, but whitespace may
  differ.
- The prototype does not implement remediation metadata storage or server-side
  cool-off logic. Those belong to the server adapter.
- The prototype does not implement `yq`, `replace_tags_with_sha`, or `issue`.

## 9. Testing strategy

- **Unit tests** for template limits, REST rendering, path safety, delete glob
  expansion, branch naming, and input parsing.
- **HTTP tests** with `httptest` for REST apply, including auth headers, error
  bodies, and the external-host policy.
- **Git integration tests** with a real local bare remote: clone, branch,
  commit, push, and verify the resulting tree.
- **CLI tests** for `plan` (text and JSON), `plan --out`, `apply --plan`, and
  confirmation.
- **Plan tests** for JSON round-tripping and rejection of traversal in a
  hand-edited plan.
- **Preview tests** for diffs, curl generation, and host annotation.
- **Web tests** for single-use login, CSRF, apply-once, loopback binding, and
  security headers.
- **Race tests** (`go test -race ./...`).
- **Lint** (`golangci-lint run ./...`).

Future tests:

- Golden plans shared between the server and the local tool.
- A GitHub API contract test with a recorded fixture.
- A GitLab forge test.

## 10. Twelve-week plan

### Weeks 1–2: design and prototype

- This document.
- Working `plan`/`apply` for REST and `minder.content`/`minder.delete`.
- Mentor review of the render/apply boundary and credential model.

### Weeks 3–4: upstream split

- Add `pkg/remediation` types to Minder.
- Move REST rendering into `pkg/remediation/rest`.
- Move PR file-change construction into `pkg/remediation/pullrequest`.
- Keep `internal/engine/actions/remediate` as thin server adapters.
- Add shared golden tests.

### Weeks 5–6: first working version

- Local tool uses the shared package instead of its prototype copies.
- REST and PR paths run against a real test repository.
- Document the credential setup and failure modes.

### Weeks 7–8: feature completeness

- `minder.yq.evaluate`.
- `minder.actions.replace_tags_with_sha`.
- `gh_branch_protection`.
- GitLab forge (if time).

### Weeks 9–11: integration

- Wire into the chosen invocation path (`minder remediate` subcommand or a
  separate binary).
- Run on real repositories.
- Improve error messages, idempotency, and dry-run output.
- Add a local web preview if the CLI feedback says it is needed.

### Week 12: docs and next steps

- User guide in the Minder docs.
- Server/local parity notes.
- A list of the next remediation types and providers.

## 11. Open questions for mentors

See [`OPEN_QUESTIONS.md`](OPEN_QUESTIONS.md). The short version:

1. Should the shared package live in `pkg/remediation` or in
   `internal/engine/actions/remediate` with an exported facade?
2. Should the server keep `Do` as the public action API, or should we change
   `engif.Action` to expose `Render` and `Apply`?
3. Is one-rule/one-entity the right default, or should the first release ship
   profile-level batching?
4. Should the CLI be a separate binary or a `minder remediate` subcommand?
5. How should we handle an existing Minder branch with no PR: force-push,
   update, or abort?
6. Do we need GitHub App installation tokens in the local tool, or are
   fine-grained PATs enough?
7. What is the minimum web preview that is worth the security surface?
8. Should `apply` require an explicit `--allow-absolute` for REST endpoints?
9. How much of the server's remediation metadata/cool-off behavior should the
   local tool reproduce?
10. Which provider should follow GitHub: GitLab, or a generic REST provider?
