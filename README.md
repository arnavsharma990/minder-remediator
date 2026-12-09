# minder-remediator

Local, credential-scoped remediation for [Minder](https://mindersec.dev/) rule
types.

Minder evaluates repositories and artifacts against security policies and can
remediate them by opening pull requests or calling APIs. Today that work runs
inside the Minder server with Minder's credentials. `minder-remediator` moves
the remediation step to the user's machine:

- **Preview first.** Render the exact API call or pull request without touching
  anything.
- **Use your own credentials.** A short-lived, narrowly scoped token is enough.
- **Reuse Minder's rule types.** The tool reads the same YAML and the same
  remediation templates.

This repository is a working prototype for the Minder local-remediator project.
It is intentionally small, but the REST and pull-request paths are end-to-end:
render, safety checks, Git operations, push, and PR creation.

## Why

Server-side remediation has three problems:

1. **Blast radius.** A GitHub App installation token can usually write to every
   repository the app is installed on. A compromised server compromises all of
   them.
2. **No preview.** Users cannot see the request or diff before it is applied.
3. **Slow iteration.** New remediation types must be built into the server
   before anyone can try them.

A local tool addresses all three. It can be scripted in CI, run interactively
before a merge, or used by rule authors while they iterate on templates.

## Status

| Capability | Status |
| --- | --- |
| `plan` for REST remediations | ✅ |
| `apply` for REST remediations | ✅ |
| `plan` for `pull_request` + `minder.content` | ✅ |
| `apply` for `pull_request` + `minder.content` | ✅ |
| `plan`/`apply` for `pull_request` + `minder.delete` | ✅ |
| Minder-compatible branch naming | ✅ |
| Path traversal protection | ✅ |
| Idempotent PR creation | ✅ |
| `minder.yq.evaluate` | ⏳ planned |
| `minder.actions.replace_tags_with_sha` | ⏳ planned |
| `gh_branch_protection` | ⏳ planned |
| `issue` remediation | ⏳ planned |
| GitLab support | ⏳ planned |
| Local web preview | ⏳ planned |
| Profile-level batch remediation | ⏳ planned |

## Install

```bash
git clone https://github.com/arnavsharma990/minder-remediator
cd minder-remediator
make build
# binary is at ./bin/minder-remediator
```

Requirements: Go 1.26+.

## Quick start

The `examples/` directory contains a REST remediation and two pull-request
remediations.

### 1. Preview a REST call

```bash
./bin/minder-remediator plan \
  --rule-type examples/rest-secret-scanning/rule-type.yaml \
  --profile examples/rest-secret-scanning/profile.yaml \
  --entity examples/rest-secret-scanning/entity.yaml \
  --eval-result examples/rest-secret-scanning/eval-result.json
```

Output:

```text
Rule type: secret_scanning
Entity:    stacklok/demo-repo-go

1. PATCH https://api.github.com/repos/stacklok/demo-repo-go
   Headers:
     Accept: application/vnd.github+json
     Content-Type: application/json
     User-Agent: minder-remediator
     X-GitHub-Api-Version: 2022-11-28
   Body:
     { "security_and_analysis": {"secret_scanning": { "status": "enabled" } } }
```

### 2. Preview a pull request

```bash
./bin/minder-remediator plan \
  --rule-type examples/pull-request-security-policy/rule-type.yaml \
  --profile examples/pull-request-security-policy/profile.yaml \
  --entity examples/pull-request-security-policy/entity.yaml \
  --eval-result examples/pull-request-security-policy/eval-result.json
```

Output:

```text
Rule type: require_security_policy
Rule:      require_security_policy
Entity:    arnavsharma990/minder-remediator-demo

1. Open pull request arnavsharma990/minder-remediator-demo main -> minder_require_security_policy_add_a_security_policy
   Repository: arnavsharma990/minder-remediator-demo
   Branches:   main -> minder_require_security_policy_add_a_security_policy
   Title:      Add a security policy
   Body:
     This pull request adds a SECURITY.md file so users know how to
     report vulnerabilities responsibly.
   Changes:
     M SECURITY.md
```

`plan` never needs a token.

### 3. Apply the pull request

Point the entity at a repository you own, then:

```bash
export GITHUB_TOKEN="$(gh auth token)"
./bin/minder-remediator apply \
  --rule-type examples/pull-request-security-policy/rule-type.yaml \
  --profile examples/pull-request-security-policy/profile.yaml \
  --entity examples/pull-request-security-policy/entity.yaml \
  --eval-result examples/pull-request-security-policy/eval-result.json
```

The tool prints the plan, asks for confirmation, then clones the repository,
creates a branch, commits the changes, pushes, and opens a pull request. If an
open PR already exists for that branch, it reports the existing PR instead of
creating a second one.

### 4. Preview a delete remediation

```bash
./bin/minder-remediator plan \
  --rule-type examples/pull-request-delete/rule-type.yaml \
  --profile examples/pull-request-delete/profile.yaml \
  --entity examples/pull-request-delete/entity.yaml \
  --eval-result examples/pull-request-delete/eval-result.json \
  --repo-dir /path/to/a/local/checkout
```

Without `--repo-dir`, the plan lists the delete patterns and resolves them
against the clone at apply time. With `--repo-dir`, the plan shows the exact
files that will be deleted.

## How it works

```text
rule-type.yaml ─┐
profile.yaml   ─┼─> loader ─> Renderer ─> Plan (JSON) ─> human/JSON output
entity.yaml    ─┤                              │
eval-result    ─┘                              ▼
                                          Executor
                                     (your credentials)
                                              │
                              ┌───────────────┴───────────────┐
                              ▼                               ▼
                        REST request                 git clone + push
                                                     + forge PR API
```

The core abstraction is deliberately small:

```go
type Renderer interface {
    Type() string
    Render(ctx context.Context, in Input) (Action, error)
}

type Executor interface {
    Type() string
    Apply(ctx context.Context, action Action) (Result, error)
}
```

`Render` is pure. It may read `--repo-dir` to expand delete globs, but it does
not call the network, write files, or create branches. `Apply` performs the
side effects. This split is what makes preview possible and what the upstream
Minder refactor should share between the server and the local tool.

## Template context

Remediation templates receive the same data Minder exposes:

| Name | Meaning |
| --- | --- |
| `.Entity` | Entity fields such as `.Entity.Owner`, `.Entity.Name`, `.Entity.DefaultBranch` |
| `.Profile` | The profile rule's `def` block |
| `.Params` | The profile rule's `params` block |
| `.EvalResultOutput` | The evaluation result output |

Helpers: `asMap`, `mapGet`, `toJson`. Templates use `missingkey=error` and a
size limit so a typo or runaway loop fails loudly.

## Credentials

- `--token` or `GITHUB_TOKEN` / `GH_TOKEN` for GitHub API calls, Git pushes, and
  PR creation.
- `--git-username` / `--git-password` for non-token HTTPS Git auth.
- Tokens are never written to disk and are redacted from plan output.

For least privilege, use a fine-grained GitHub token that can only write to the
target repository, and only for the duration of the remediation.

## Safety

- **Path traversal:** rendered paths must be clean, repository-relative paths.
  Absolute paths, `..`, backslashes, colons, and NUL bytes are rejected.
- **No empty PRs:** if the rendered content already matches the repository, the
  tool skips the commit and PR.
- **No duplicate PRs:** the tool checks for an open PR on the generated branch
  before pushing.
- **Branch naming matches Minder:** the same rule and title produce the same
  branch name as the server, so the two do not fight over separate PRs.
- **Delete globs** are checked for traversal and only delete files, never
  directories.
- **REST bodies** must render to valid JSON.

## Development

```bash
make test        # go test ./...
make test-race   # go test -race ./...
make vet         # go vet ./...
make lint        # golangci-lint run ./...
make build       # ./bin/minder-remediator
```

The test suite includes:

- Template rendering and size limits.
- REST render/apply against `httptest`.
- Pull-request render/apply against a real local bare Git remote and a fake
  forge.
- CLI end-to-end tests for `plan`, JSON output, `apply`, and confirmation.

## Relationship to Minder

The longer-term goal is one implementation shared by the Minder server and this
tool. See:

- [`docs/DESIGN.md`](docs/DESIGN.md) for the design and trade-offs.
- [`docs/UPSTREAM.md`](docs/UPSTREAM.md) for the concrete refactor that moves
  rendering into a reusable `pkg/remediation` package.
- [`docs/OPEN_QUESTIONS.md`](docs/OPEN_QUESTIONS.md) for questions to discuss
  with the mentors.

## License

Apache-2.0. See [LICENSE](LICENSE).
