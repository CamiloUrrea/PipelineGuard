// Package parsers converts the raw output of individual security scanners
// (gitleaks, trivy, ...) into a single shared representation, Finding, so the
// rest of PipelineGuard can consolidate results without caring which tool
// produced them.
package parsers

// Finding is the normalized representation of a single security issue reported
// by any scanner. Every parser in this package maps its tool-specific output
// onto this struct.
type Finding struct {
	// Tool is the name of the scanner that produced the finding, e.g. "gitleaks".
	Tool string

	// Severity is the normalized severity level. One of:
	// CRITICAL | HIGH | MEDIUM | LOW | INFO.
	Severity string

	// File is the path (relative to the scanned repo) where the issue was found.
	File string

	// Line is the 1-based line number the issue starts at. 0 means "unknown".
	Line int

	// Rule is the tool-specific identifier of the rule that fired, e.g. the
	// gitleaks RuleID "generic-api-key".
	Rule string

	// Message is a short human-readable description of the issue.
	Message string

	// Commit is the full id of the commit that introduced the issue. Empty when
	// the scanner does not work on git history (trivy).
	Commit string

	// LineGone is true when the line reported at Commit is not in that file at
	// HEAD anymore, so Line only makes sense at Commit. It does NOT mean the
	// issue is solved: a leaked secret stays in the history.
	LineGone bool

	// Preexisting is true when the secret was committed before this pull
	// request: a base branch is known, the finding has a Commit, and that commit
	// is not one the PR adds. It stays false when that cannot be told (no base,
	// or trivy, whose findings have no commit), so "false" never means "proven
	// new".
	Preexisting bool

	// Fingerprint identifies a gitleaks finding in a .gitleaksignore file. It
	// never contains the secret.
	Fingerprint string

	// Package, InstalledVersion and FixedVersion describe a vulnerable
	// dependency (trivy only). FixedVersion is empty when there is no fix yet,
	// and may list one version per maintained branch ("1.2.4, 2.0.1").
	Package          string
	InstalledVersion string
	FixedVersion     string

	// RequiredBy names the project's own dependencies that bring Package in.
	// Empty when the project depends on it directly or trivy does not know.
	RequiredBy []string
}
