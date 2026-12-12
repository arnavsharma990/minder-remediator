// SPDX-FileCopyrightText: Copyright 2026 The minder-remediator Authors
// SPDX-License-Identifier: Apache-2.0

// Package preview turns a plan into a reviewable, UI-friendly view. It adds
// diffs, a rendered curl command, and host information without changing the
// plan itself.
package preview

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sergi/go-diff/diffmatchpatch"

	"github.com/arnavsharma990/minder-remediator/pkg/remediate"
)

// MaxDiffLines caps a single file diff so a generated policy file cannot make
// the browser render an unbounded document.
const MaxDiffLines = 500

// View is the JSON payload consumed by the local web UI.
type View struct {
	Plan            remediate.Plan `json:"plan"`
	RemediationType string         `json:"remediation_type"`
	ActionCount     int            `json:"action_count"`
	CanApply        bool           `json:"can_apply"`
	ApplyBlocker    string         `json:"apply_blocker,omitempty"`
	Actions         []ActionView   `json:"actions"`
	Warnings        []string       `json:"warnings,omitempty"`
	GeneratedAt     time.Time      `json:"generated_at"`
}

// ActionView is one rendered action with presentation data.
type ActionView struct {
	Kind             remediate.Kind        `json:"kind"`
	Summary          string                `json:"summary"`
	Warnings         []string              `json:"warnings,omitempty"`
	REST             *RESTView             `json:"rest,omitempty"`
	PullRequest      *PRView               `json:"pull_request,omitempty"`
	BranchProtection *BranchProtectionView `json:"branch_protection,omitempty"`
}

// RESTView is a rendered HTTP request with a safe copy-paste command.
type RESTView struct {
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Host         string            `json:"host"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         string            `json:"body,omitempty"`
	Curl         string            `json:"curl"`
	ExternalHost bool              `json:"external_host,omitempty"`
	APIBaseHost  string            `json:"api_base_host,omitempty"`
}

// PRView is a rendered pull request with per-file diffs.
type PRView struct {
	Owner      string     `json:"owner"`
	Repo       string     `json:"repo"`
	CloneURL   string     `json:"clone_url,omitempty"`
	BaseBranch string     `json:"base_branch"`
	HeadBranch string     `json:"head_branch"`
	Title      string     `json:"title"`
	Body       string     `json:"body"`
	Files      []FileView `json:"files"`
}

// BranchProtectionView is a rendered gh_branch_protection merge patch.
type BranchProtectionView struct {
	Owner  string `json:"owner"`
	Repo   string `json:"repo"`
	Branch string `json:"branch"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Patch  string `json:"patch"`
}

// FileView is one file change and its line diff.
type FileView struct {
	Path       string     `json:"path"`
	Status     string     `json:"status"`
	Mode       string     `json:"mode,omitempty"`
	Additions  int        `json:"additions"`
	Deletions  int        `json:"deletions"`
	Lines      []DiffLine `json:"lines,omitempty"`
	Truncated  bool       `json:"truncated,omitempty"`
	Note       string     `json:"note,omitempty"`
	SourcePath string     `json:"source_path,omitempty"`
}

// DiffLine is one line in a file diff. Type is "add", "del", or "ctx".
type DiffLine struct {
	Type string `json:"type"`
	Old  int    `json:"old,omitempty"`
	New  int    `json:"new,omitempty"`
	Text string `json:"text"`
}

// Build creates a view for a plan. repoDir is optional and only used to diff
// pull-request content against a local checkout.
func Build(plan remediate.Plan, repoDir string) View {
	view := View{
		Plan:        plan,
		ActionCount: len(plan.Actions),
		CanApply:    !plan.Empty(),
		GeneratedAt: plan.GeneratedAt,
		Warnings:    append([]string(nil), plan.Warnings...),
	}
	if view.GeneratedAt.IsZero() {
		view.GeneratedAt = time.Now().UTC()
	}
	if len(plan.Actions) > 0 {
		view.RemediationType = string(plan.Actions[0].Kind)
	}

	for _, action := range plan.Actions {
		actionView := ActionView{
			Kind:     action.Kind,
			Summary:  action.Summary,
			Warnings: append([]string(nil), action.Warnings...),
		}
		switch action.Kind {
		case remediate.KindREST:
			actionView.REST = buildREST(action.REST)
		case remediate.KindPullRequest:
			actionView.PullRequest = buildPR(action.PullRequest, repoDir)
		case remediate.KindBranchProtection:
			actionView.BranchProtection = buildBranchProtection(action.BranchProtection)
		}
		view.Actions = append(view.Actions, actionView)
	}
	return view
}

func buildREST(action *remediate.RESTAction) *RESTView {
	if action == nil {
		return nil
	}
	headers := remediate.RedactedHeaders(action.Headers)
	host := ""
	if parsed, err := url.Parse(action.URL); err == nil {
		host = parsed.Host
	}
	return &RESTView{
		Method:  action.Method,
		URL:     action.URL,
		Host:    host,
		Headers: headers,
		Body:    action.Body,
		Curl:    curlCommand(action, headers),
	}
}

// AnnotateBaseHost marks requests that leave the configured API host. The
// caller supplies the base URL because it is an apply-time setting, not part
// of the immutable plan.
func (v View) AnnotateBaseHost(apiBase string) View {
	base, err := url.Parse(apiBase)
	if err != nil || base.Host == "" {
		return v
	}
	for i := range v.Actions {
		rest := v.Actions[i].REST
		if rest != nil {
			rest.APIBaseHost = base.Host
			rest.ExternalHost = !strings.EqualFold(rest.Host, base.Host)
		}
		protection := v.Actions[i].BranchProtection
		if protection != nil {
			protection.URL = strings.TrimRight(apiBase, "/") + protectionPath(protection.Owner, protection.Repo, protection.Branch)
		}
	}
	return v
}

func protectionPath(owner, repo, branch string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) +
		"/branches/" + url.PathEscape(branch) + "/protection"
}

func buildBranchProtection(action *remediate.BranchProtectionAction) *BranchProtectionView {
	if action == nil {
		return nil
	}
	patch := action.Patch
	var value any
	if json.Unmarshal([]byte(action.Patch), &value) == nil {
		if encoded, err := json.MarshalIndent(value, "", "  "); err == nil {
			patch = string(encoded)
		}
	}
	return &BranchProtectionView{
		Owner:  action.Owner,
		Repo:   action.Repo,
		Branch: action.Branch,
		Method: "PUT",
		Patch:  patch,
	}
}

func buildPR(action *remediate.PRAction, repoDir string) *PRView {
	if action == nil {
		return nil
	}
	view := &PRView{
		Owner:      action.Owner,
		Repo:       action.Repo,
		CloneURL:   action.CloneURL,
		BaseBranch: action.BaseBranch,
		HeadBranch: action.HeadBranch,
		Title:      action.Title,
		Body:       action.Body,
	}
	for _, change := range action.Changes {
		view.Files = append(view.Files, buildFile(change, repoDir))
	}
	if len(action.DeletePatterns) > 0 && len(view.Files) == 0 {
		view.Files = append(view.Files, FileView{
			Path:   strings.Join(action.DeletePatterns, ", "),
			Status: "pending",
			Note:   "Delete patterns are resolved against the checkout when the plan is applied.",
		})
	}
	return view
}

func buildFile(change remediate.FileChange, repoDir string) FileView {
	file := FileView{
		Path:   change.Path,
		Status: "added",
		Mode:   change.Mode,
	}
	if change.Delete {
		file.Status = "deleted"
	}

	original := ""
	if repoDir != "" {
		fullPath := filepath.Join(repoDir, filepath.FromSlash(change.Path))
		if data, err := os.ReadFile(fullPath); err == nil {
			original = string(data)
			file.SourcePath = fullPath
			if !change.Delete {
				file.Status = "modified"
			}
		}
	}

	target := change.Content
	if change.Delete {
		target = ""
	}
	lines, truncated := diffLines(original, target)
	file.Lines = lines
	file.Truncated = truncated
	for _, line := range lines {
		switch line.Type {
		case "add":
			file.Additions++
		case "del":
			file.Deletions++
		}
	}
	if change.Delete && original == "" {
		file.Note = "File content is not available locally; apply will delete the file if it exists."
	}
	return file
}

func diffLines(before, after string) ([]DiffLine, bool) {
	dmp := diffmatchpatch.New()
	chars1, chars2, lineArray := dmp.DiffLinesToChars(before, after)
	diffs := dmp.DiffMain(chars1, chars2, false)
	diffs = dmp.DiffCharsToLines(diffs, lineArray)
	dmp.DiffCleanupSemantic(diffs)

	lines := make([]DiffLine, 0, 32)
	oldLine, newLine := 1, 1
	truncated := false
	for _, diff := range diffs {
		for _, text := range splitLines(diff.Text) {
			if len(lines) >= MaxDiffLines {
				truncated = true
				return lines, truncated
			}
			switch diff.Type {
			case diffmatchpatch.DiffInsert:
				lines = append(lines, DiffLine{Type: "add", New: newLine, Text: text})
				newLine++
			case diffmatchpatch.DiffDelete:
				lines = append(lines, DiffLine{Type: "del", Old: oldLine, Text: text})
				oldLine++
			default:
				lines = append(lines, DiffLine{Type: "ctx", Old: oldLine, New: newLine, Text: text})
				oldLine++
				newLine++
			}
		}
	}
	return lines, truncated
}

func splitLines(text string) []string {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func curlCommand(action *remediate.RESTAction, headers map[string]string) string {
	if action == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("curl -sS -X ")
	b.WriteString(action.Method)
	b.WriteString(" \\\n")
	b.WriteString("  ")
	b.WriteString(shellQuote(action.URL))
	b.WriteString(" \\\n")

	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		b.WriteString("  -H ")
		b.WriteString(shellQuote(key + ": " + headers[key]))
		b.WriteString(" \\\n")
	}
	if shouldShowTokenHint(action.URL, headers) {
		b.WriteString("  -H \"Authorization: Bearer $GITHUB_TOKEN\" \\\n")
	}
	if action.Body != "" {
		b.WriteString("  --data-raw ")
		b.WriteString(shellQuote(action.Body))
		b.WriteString(" \\\n")
	}
	b.WriteString("  -i")
	return b.String()
}

func shouldShowTokenHint(rawURL string, headers map[string]string) bool {
	if _, ok := headers["Authorization"]; ok {
		return true
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return parsed.Host == "api.github.com"
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// SummaryLine is a one-line description used in logs and terminal output.
func SummaryLine(view View) string {
	switch {
	case view.ActionCount == 0:
		return "No remediation actions"
	case view.ActionCount == 1:
		return fmt.Sprintf("1 %s action ready for review", view.RemediationType)
	default:
		return fmt.Sprintf("%d actions ready for review", view.ActionCount)
	}
}
