// Package report renders a slice of normalized findings (plus the pre-computed
// risk score and per-severity counts) into a Markdown report meant to be posted
// as a pull-request comment.
package report

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/parsers"
)

// maxDetailRows caps the detail table. Rows are sorted by severity first, so
// whatever is left out is the least severe. The SARIF is never truncated.
const maxDetailRows = 100

// maxMarkdownChars is the safety net below GitHub's 65,536-character limit for
// a comment body: if the capped table is still too long (very long messages),
// rows are dropped until it fits. It counts characters (runes), not bytes,
// because that is how GitHub measures the limit.
const maxMarkdownChars = 60000

// severityDisplayOrder is the fixed order severities are presented in, both in
// the summary table and the detail table. This is a presentation concern only
// and is deliberately kept separate from internal/scoring's weights.
var severityDisplayOrder = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

// severityRank returns the position of a severity in severityDisplayOrder.
// Unrecognized severities sort after every known one (in their original order).
func severityRank(severity string) int {
	for i, s := range severityDisplayOrder {
		if s == severity {
			return i
		}
	}
	return len(severityDisplayOrder)
}

// escapeTableCell makes s safe to place inside a Markdown table cell: a literal
// "|" would otherwise be read as a column separator and break the row, so it is
// escaped as "\|". A line break (a file name can contain one) would end the row,
// so line breaks and the other control characters become a space.
func escapeTableCell(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.ReplaceAll(s, "|", `\|`)
}

// shortCommitLen is how many characters of a commit id are shown to the user.
const shortCommitLen = 10

// messageWithContext returns the finding's message plus, when it comes from the
// git history, the commit and whether the reported line is still in the file.
//
// For a dependency, it adds the version that fixes it.
func messageWithContext(f parsers.Finding) string {
	if f.Package != "" {
		if f.FixedVersion == "" {
			return f.Message + " (sin corrección disponible)"
		}
		return fmt.Sprintf("%s (corregido en %s)", f.Message, f.FixedVersion)
	}
	if f.Commit == "" {
		return f.Message
	}
	commit := f.Commit[:min(len(f.Commit), shortCommitLen)]
	if f.LineGone {
		return fmt.Sprintf("%s (commit %s; esa línea ya no está en el archivo actual, pero sigue en el historial)", f.Message, commit)
	}
	return fmt.Sprintf("%s (commit %s)", f.Message, commit)
}

// Options are the extra facts GenerateMarkdownWith can show. The zero value
// gives the same report as GenerateMarkdown.
type Options struct {
	// IgnoredByPath is how many findings ignore_paths removed before the report.
	// When positive, the report says so: they are not "no findings".
	IgnoredByPath int
	// Accepted is how many findings .pipelineguard-accepted.yml hid. Like
	// IgnoredByPath, it is stated in the report and never reads as "no findings".
	Accepted int
	// AcceptedExpired is how many acceptances expired: their findings are in the
	// report again.
	AcceptedExpired int
}

// GenerateMarkdown builds the PR-comment Markdown report with no extra options.
// See GenerateMarkdownWith.
func GenerateMarkdown(findings []parsers.Finding, score int, countsBySeverity map[string]int, coverageNotices []string) string {
	return GenerateMarkdownWith(findings, score, countsBySeverity, coverageNotices, Options{})
}

// GenerateMarkdownWith builds the PR-comment Markdown report.
//
//   - Always: a title line with the total risk score.
//   - If countsBySeverity is non-empty: a summary table of counts, in
//     severityDisplayOrder, listing only the severities present.
//   - Each coverage notice, right below the title: something that could not be
//     reviewed must be seen before the results.
//   - If opts.IgnoredByPath > 0: a line saying how many findings ignore_paths
//     hid, below the coverage notices.
//   - If opts.Accepted > 0: a line saying how many findings were accepted in
//     .pipelineguard-accepted.yml, next to the ignore_paths one; and, if
//     opts.AcceptedExpired > 0, one saying acceptances expired.
//   - If findings is empty: a short "no findings" line (no empty table), which
//     claims nothing beyond what was reviewed when there are coverage notices,
//     and nothing beyond what ignore_paths and the acceptances left in view when
//     they hid findings. The plain "✅ No se encontraron hallazgos." is only for
//     a report where nothing was hidden.
//   - Otherwise: a detail table sorted by severity (severityDisplayOrder) and,
//     within a severity, by file name. Every text cell goes through
//     escapeTableCell so a "|" inside a finding cannot break the table.
//   - The detail table lists at most maxDetailRows rows and the whole report
//     stays within maxMarkdownChars; when rows are omitted, a notice says how
//     many and points to the Security tab / SARIF for the full list.
func GenerateMarkdownWith(findings []parsers.Finding, score int, countsBySeverity map[string]int, coverageNotices []string, opts Options) string {
	var b strings.Builder

	fmt.Fprintf(&b, "## 🛡️ PipelineGuard — Risk Score: %d\n", score)

	for _, notice := range coverageNotices {
		fmt.Fprintf(&b, "\n> ⚠️ **Revisión incompleta:** %s\n", notice)
	}

	if opts.IgnoredByPath > 0 {
		fmt.Fprintf(&b, "\n> ℹ️ Se ignoraron %d hallazgo(s) por ignore_paths.\n", opts.IgnoredByPath)
	}

	if line := accept.AcceptedLine(opts.Accepted); line != "" {
		fmt.Fprintf(&b, "\n> ℹ️ %s\n", line)
	}
	if line := accept.ExpiredLine(opts.AcceptedExpired); line != "" {
		fmt.Fprintf(&b, "\n> ℹ️ %s\n", line)
	}

	if len(countsBySeverity) > 0 {
		b.WriteString("\n| Severidad | Hallazgos |\n")
		b.WriteString("|---|---|\n")
		for _, sev := range severityDisplayOrder {
			if n, ok := countsBySeverity[sev]; ok {
				fmt.Fprintf(&b, "| %s | %d |\n", sev, n)
			}
		}
	}

	if len(findings) == 0 {
		switch {
		case opts.Accepted > 0:
			outside := "lo aceptado en " + accept.FileName
			if opts.IgnoredByPath > 0 {
				outside = "ignore_paths ni de " + outside
			}
			if len(coverageNotices) > 0 {
				fmt.Fprintf(&b, "\nNo quedaron hallazgos fuera de %s en lo que se pudo revisar.\n", outside)
			} else {
				fmt.Fprintf(&b, "\nNo quedaron hallazgos fuera de %s.\n", outside)
			}
			return b.String()
		case opts.IgnoredByPath > 0 && len(coverageNotices) > 0:
			b.WriteString("\nNo quedaron hallazgos fuera de ignore_paths en lo que se pudo revisar.\n")
			return b.String()
		case opts.IgnoredByPath > 0:
			b.WriteString("\nNo quedaron hallazgos fuera de ignore_paths.\n")
			return b.String()
		}
		if len(coverageNotices) > 0 {
			b.WriteString("\nNo se encontraron hallazgos en lo que se pudo revisar.\n")
			return b.String()
		}
		b.WriteString("\n✅ No se encontraron hallazgos.\n")
		return b.String()
	}

	// New findings first, so that truncation drops the old ones first; then by
	// severity and file. Without Preexisting findings the first key is constant
	// and the order is the one it always was.
	sorted := make([]parsers.Finding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Preexisting != sorted[j].Preexisting {
			return !sorted[i].Preexisting
		}
		ri, rj := severityRank(sorted[i].Severity), severityRank(sorted[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return sorted[i].File < sorted[j].File
	})

	rows := make([]string, len(sorted))
	newCount := 0
	for i, f := range sorted {
		rows[i] = fmt.Sprintf("| %s | %s | %s:%d | %s | %s |\n",
			escapeTableCell(f.Severity), escapeTableCell(f.Tool), escapeTableCell(f.File),
			f.Line, escapeTableCell(f.Rule), escapeTableCell(messageWithContext(f)))
		if !f.Preexisting {
			newCount++
		}
	}
	split := newCount < len(sorted)

	// Keep at most maxDetailRows, then drop rows from the end (the old ones
	// first, then the least severe) until the whole comment fits in
	// maxMarkdownChars.
	shown := min(len(rows), maxDetailRows)
	prefix := utf8.RuneCountInString(b.String())
	for shown > 0 && prefix+utf8.RuneCountInString(detail(rows, shown, newCount, split))+
		utf8.RuneCountInString(truncationNotice(shown, len(rows), split)) > maxMarkdownChars {
		shown--
	}

	b.WriteString(detail(rows, shown, newCount, split))
	b.WriteString(truncationNotice(shown, len(rows), split))

	return b.String()
}

const tableHeader = "\n| Severidad | Herramienta | Archivo:Línea | Regla | Mensaje |\n|---|---|---|---|---|\n"

// detail renders the first shown rows. rows[:newCount] are findings of the pull
// request; with split, the rest go under their own heading.
func detail(rows []string, shown, newCount int, split bool) string {
	var b strings.Builder
	if !split {
		if shown > 0 {
			b.WriteString(tableHeader)
			for _, r := range rows[:shown] {
				b.WriteString(r)
			}
		}
		return b.String()
	}

	b.WriteString("\n### En este PR\n")
	switch shownNew := min(shown, newCount); {
	case newCount == 0:
		b.WriteString("\nNo hay hallazgos nuevos en este PR.\n")
	case shownNew == 0:
		b.WriteString("\nNo se muestran por el límite de tamaño del comentario (ver el aviso al final).\n")
	default:
		b.WriteString(tableHeader)
		for _, r := range rows[:shownNew] {
			b.WriteString(r)
		}
	}

	b.WriteString("\n### Claves que ya estaban en el historial\n")
	b.WriteString("\nEstas claves no son de este PR, pero siguen expuestas y deben revocarse.\n")
	if shown > newCount {
		b.WriteString(tableHeader)
		for _, r := range rows[newCount:shown] {
			b.WriteString(r)
		}
	} else {
		b.WriteString("\nNo se muestran por el límite de tamaño del comentario (ver el aviso al final).\n")
	}
	return b.String()
}

// truncationNotice is the line appended below the detail when only shown of
// total findings are listed; it is empty when nothing was omitted.
func truncationNotice(shown, total int, split bool) string {
	if shown >= total {
		return ""
	}
	which := "los de mayor severidad"
	if split {
		which = "los de este PR primero y, dentro de cada grupo, los de mayor severidad"
	}
	return fmt.Sprintf("\n> ⚠️ Se muestran %d de %d hallazgos (%s); se omitieron %d "+
		"para no exceder el límite de tamaño de los comentarios de GitHub. "+
		"El detalle completo está en la pestaña **Security** del repositorio y en el archivo SARIF.\n",
		shown, total, which, total-shown)
}
