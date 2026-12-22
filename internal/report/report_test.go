package report

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/parsers"
)

func TestGenerateMarkdown_NoFindings(t *testing.T) {
	out := GenerateMarkdown(nil, 0, map[string]int{}, nil)

	assert.Contains(t, out, "Risk Score: 0")
	assert.Contains(t, out, "No se encontraron hallazgos")
	// No detail table header when there are no findings.
	assert.NotContains(t, out, "Archivo:Línea")
	// No summary table either (empty counts map).
	assert.NotContains(t, out, "| Severidad | Hallazgos |")
}

func TestGenerateMarkdown_SingleFinding(t *testing.T) {
	findings := []parsers.Finding{
		{
			Tool:     "gitleaks",
			Severity: "CRITICAL",
			File:     "config/settings.py",
			Line:     12,
			Rule:     "generic-api-key",
			Message:  "Generic API Key",
		},
	}
	out := GenerateMarkdown(findings, 10, map[string]int{"CRITICAL": 1}, nil)

	assert.Contains(t, out, "Risk Score: 10")
	// Summary table.
	assert.Contains(t, out, "| Severidad | Hallazgos |")
	assert.Contains(t, out, "| CRITICAL | 1 |")
	// Detail table row with every field.
	assert.Contains(t, out, "| Severidad | Herramienta | Archivo:Línea | Regla | Mensaje |")
	assert.Contains(t, out, "| CRITICAL | gitleaks | config/settings.py:12 | generic-api-key | Generic API Key |")
}

func TestGenerateMarkdown_MixedSeveritiesOrdering(t *testing.T) {
	findings := []parsers.Finding{
		{Tool: "trivy", Severity: "LOW", File: "go.sum", Line: 0, Rule: "CVE-LOW", Message: "low sev"},
		{Tool: "trivy", Severity: "CRITICAL", File: "go.sum", Line: 0, Rule: "CVE-CRIT", Message: "crit sev"},
		{Tool: "trivy", Severity: "MEDIUM", File: "go.sum", Line: 0, Rule: "CVE-MED", Message: "med sev"},
	}
	out := GenerateMarkdown(findings, 13, map[string]int{"CRITICAL": 1, "MEDIUM": 1, "LOW": 1}, nil)

	crit := strings.Index(out, "CVE-CRIT")
	med := strings.Index(out, "CVE-MED")
	low := strings.Index(out, "CVE-LOW")

	assert.NotEqual(t, -1, crit)
	assert.NotEqual(t, -1, med)
	assert.NotEqual(t, -1, low)
	assert.Less(t, crit, med, "CRITICAL row must come before MEDIUM row")
	assert.Less(t, med, low, "MEDIUM row must come before LOW row")
}

func TestGenerateMarkdown_SameSeveritySortedByFile(t *testing.T) {
	findings := []parsers.Finding{
		{Tool: "trivy", Severity: "HIGH", File: "z.mod", Line: 0, Rule: "CVE-Z", Message: "z"},
		{Tool: "trivy", Severity: "HIGH", File: "a.mod", Line: 0, Rule: "CVE-A", Message: "a"},
	}
	out := GenerateMarkdown(findings, 10, map[string]int{"HIGH": 2}, nil)

	assert.Less(t, strings.Index(out, "CVE-A"), strings.Index(out, "CVE-Z"),
		"within the same severity, rows must be sorted by file name")
}

func TestGenerateMarkdown_EmptyCountsNoSummaryTable(t *testing.T) {
	findings := []parsers.Finding{
		{Tool: "gitleaks", Severity: "CRITICAL", File: "a.py", Line: 1, Rule: "r", Message: "m"},
	}
	out := GenerateMarkdown(findings, 10, map[string]int{}, nil)

	assert.NotContains(t, out, "| Severidad | Hallazgos |")
	// Detail table is still present.
	assert.Contains(t, out, "| Severidad | Herramienta | Archivo:Línea | Regla | Mensaje |")
}

func TestEscapeTableCell(t *testing.T) {
	assert.Equal(t, "no pipes here", escapeTableCell("no pipes here"))
	assert.Equal(t, `path A\|path B`, escapeTableCell("path A|path B"))
	assert.Equal(t, `\|a\|\|b\|`, escapeTableCell("|a||b|"))
	assert.Equal(t, "", escapeTableCell(""))
	assert.Equal(t, "a b c d e", escapeTableCell("a\nb\rc\td\x1be"), "line breaks and control characters become a space")
	assert.Equal(t, "ñandú ✓", escapeTableCell("ñandú ✓"))
}

func TestGenerateMarkdown_FileNameWithALineBreakKeepsTheTable(t *testing.T) {
	findings := []parsers.Finding{
		{Tool: "gitleaks", Severity: "CRITICAL", File: "evil\nname|x.py", Line: 1, Rule: "r", Message: "m"},
	}

	out := GenerateMarkdown(findings, 10, map[string]int{"CRITICAL": 1}, nil)

	rows := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "name") {
			rows++
			assert.True(t, strings.HasPrefix(line, "| CRITICAL |"), "the whole row stays on one line: %q", line)
			assert.Contains(t, line, `evil name\|x.py:1`)
		}
	}
	assert.Equal(t, 1, rows)
}

// countUnescapedPipes counts the "|" characters in line that are real column
// separators, i.e. not preceded by a backslash.
func countUnescapedPipes(line string) int {
	n := 0
	for i, r := range line {
		if r == '|' && (i == 0 || line[i-1] != '\\') {
			n++
		}
	}
	return n
}

func TestGenerateMarkdown_PipeInFieldsIsEscaped(t *testing.T) {
	findings := []parsers.Finding{
		{
			Tool:     "trivy",
			Severity: "HIGH",
			File:     "dir|with|pipes/go.sum",
			Line:     0,
			Rule:     "CVE|2024",
			Message:  "path A|path B",
		},
	}
	out := GenerateMarkdown(findings, 5, map[string]int{"HIGH": 1}, nil)

	assert.Contains(t, out, `path A\|path B`)
	assert.Contains(t, out, `dir\|with\|pipes/go.sum:0`)
	assert.Contains(t, out, `CVE\|2024`)

	var header, row string
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "| Severidad | Herramienta"):
			header = line
		case strings.HasPrefix(line, "| HIGH | trivy"):
			row = line
		}
	}
	require.NotEmpty(t, header, "detail table header not found")
	require.NotEmpty(t, row, "detail table row not found")

	// 5 columns -> 6 separators, and the finding row must match the header.
	assert.Equal(t, 6, countUnescapedPipes(header))
	assert.Equal(t, countUnescapedPipes(header), countUnescapedPipes(row),
		"a '|' inside a field must not add columns to the row: %q", row)
}

// detailRows returns the detail-table rows of a generated report (5 columns,
// excluding the header and the separator line), in output order.
func detailRows(out string) []string {
	var rows []string
	for _, line := range strings.Split(out, "\n") {
		if countUnescapedPipes(line) == 6 &&
			!strings.HasPrefix(line, "| Severidad |") && !strings.HasPrefix(line, "|---") {
			rows = append(rows, line)
		}
	}
	return rows
}

// manyFindings returns n CRITICAL findings with distinct, sortable file names.
func manyFindings(n int, message string) []parsers.Finding {
	findings := make([]parsers.Finding, n)
	for i := range findings {
		findings[i] = parsers.Finding{
			Tool: "gitleaks", Severity: "CRITICAL",
			File: fmt.Sprintf("f%04d.py", i), Line: 1, Rule: "r", Message: message,
		}
	}
	return findings
}

func TestGenerateMarkdown_NoFindingsNoTruncationNotice(t *testing.T) {
	out := GenerateMarkdown(nil, 0, map[string]int{}, nil)

	assert.Empty(t, detailRows(out))
	assert.NotContains(t, out, "se omitieron")
}

func TestGenerateMarkdown_ExactlyMaxDetailRowsNotTruncated(t *testing.T) {
	out := GenerateMarkdown(manyFindings(maxDetailRows, "m"), 0, map[string]int{"CRITICAL": maxDetailRows}, nil)

	assert.Len(t, detailRows(out), maxDetailRows)
	assert.NotContains(t, out, "se omitieron")
}

func TestGenerateMarkdown_OverMaxDetailRowsOmitsLeastSevere(t *testing.T) {
	// The single LOW finding comes first in the input, but after sorting it is
	// the least severe row, so it is the one left out.
	findings := append([]parsers.Finding{
		{Tool: "trivy", Severity: "LOW", File: "a.mod", Line: 0, Rule: "CVE-LOW", Message: "low"},
	}, manyFindings(maxDetailRows, "m")...)
	out := GenerateMarkdown(findings, 0, map[string]int{"CRITICAL": maxDetailRows, "LOW": 1}, nil)

	rows := detailRows(out)
	assert.Len(t, rows, maxDetailRows)
	assert.NotContains(t, out, "CVE-LOW", "the least severe finding must be the one omitted")
	for _, r := range rows {
		assert.True(t, strings.HasPrefix(r, "| CRITICAL |"), "unexpected row kept: %q", r)
	}
	// Sort within a severity (by file) is preserved after truncating.
	assert.True(t, strings.HasPrefix(rows[0], "| CRITICAL | gitleaks | f0000.py:1 |"))
	assert.True(t, strings.HasPrefix(rows[len(rows)-1], fmt.Sprintf("| CRITICAL | gitleaks | f%04d.py:1 |", maxDetailRows-1)))

	assert.Contains(t, out, fmt.Sprintf("Se muestran %d de %d hallazgos", maxDetailRows, maxDetailRows+1))
	assert.Contains(t, out, "se omitieron 1 ")
	assert.Contains(t, out, "**Security**")
	assert.Contains(t, out, "SARIF")
}

func TestGenerateMarkdown_HugeMessagesTriggerSafetyNet(t *testing.T) {
	// 10 rows of ~10,000 characters each: under maxDetailRows, but far over
	// maxMarkdownChars, so the safety net has to drop rows.
	findings := append(manyFindings(9, strings.Repeat("x", 10000)),
		parsers.Finding{Tool: "trivy", Severity: "HIGH", File: "go.sum", Line: 0, Rule: "CVE-HIGH", Message: strings.Repeat("y", 10000)})
	out := GenerateMarkdown(findings, 0, map[string]int{"CRITICAL": 9, "HIGH": 1}, nil)

	assert.LessOrEqual(t, utf8.RuneCountInString(out), maxMarkdownChars)
	rows := detailRows(out)
	require.NotEmpty(t, rows)
	assert.Less(t, len(rows), len(findings))
	assert.NotContains(t, out, "CVE-HIGH", "the HIGH row sorts last, so it is dropped first")
	assert.Contains(t, out, fmt.Sprintf("Se muestran %d de %d hallazgos", len(rows), len(findings)))
	assert.Contains(t, out, fmt.Sprintf("se omitieron %d ", len(findings)-len(rows)))
}

func TestGenerateMarkdown_LimitCountsCharactersNotBytes(t *testing.T) {
	// 5 × 10,000 "é" = ~50,000 characters but ~100,000 bytes: it fits in
	// characters, so nothing may be dropped.
	out := GenerateMarkdown(manyFindings(5, strings.Repeat("é", 10000)), 0, map[string]int{"CRITICAL": 5}, nil)

	assert.Greater(t, len(out), maxMarkdownChars, "test premise: the report is over the limit in bytes")
	assert.LessOrEqual(t, utf8.RuneCountInString(out), maxMarkdownChars)
	assert.Len(t, detailRows(out), 5)
	assert.NotContains(t, out, "se omitieron")
}

func TestGenerateMarkdown_CoverageNotice(t *testing.T) {
	md := GenerateMarkdown(nil, 0, nil, []string{"falta historial"})
	assert.Contains(t, md, "> ⚠️ **Revisión incompleta:** falta historial\n")
	assert.Contains(t, md, "No se encontraron hallazgos en lo que se pudo revisar.")
	assert.NotContains(t, md, "✅", "an incomplete review must not look like a clean one")

	f := []parsers.Finding{{Tool: "gitleaks", Severity: "CRITICAL", File: "a.py", Line: 1, Rule: "r", Message: "m"}}
	md = GenerateMarkdown(f, 10, map[string]int{"CRITICAL": 1}, []string{"falta historial"})
	assert.Less(t, strings.Index(md, "Revisión incompleta"), strings.Index(md, "a.py:1"))
}

func TestMessageWithContext(t *testing.T) {
	f := parsers.Finding{Message: "m"}
	assert.Equal(t, "m", messageWithContext(f))

	f.Commit = "0123456789abcdef0123456789abcdef01234567"
	assert.Equal(t, "m (commit 0123456789)", messageWithContext(f))

	f.LineGone = true
	assert.Contains(t, messageWithContext(f), "commit 0123456789; esa línea ya no está en el archivo actual, pero sigue en el historial")

	f.Commit = "abc"
	assert.NotPanics(t, func() { messageWithContext(f) })
}

func TestMessageWithContext_FixedVersion(t *testing.T) {
	f := parsers.Finding{Message: "m", Package: "lodash", FixedVersion: "4.17.21"}
	assert.Equal(t, "m (corregido en 4.17.21)", messageWithContext(f))
	f.FixedVersion = ""
	assert.Equal(t, "m (sin corrección disponible)", messageWithContext(f))
}

func TestGenerateMarkdownWith_ZeroOptionsEqualsGenerateMarkdown(t *testing.T) {
	findings := []parsers.Finding{{Tool: "gitleaks", Severity: "HIGH", File: "a.py", Line: 1, Rule: "r", Message: "m"}}
	counts := map[string]int{"HIGH": 1}
	assert.Equal(t,
		GenerateMarkdown(findings, 3, counts, []string{"n"}),
		GenerateMarkdownWith(findings, 3, counts, []string{"n"}, Options{}))
}

func TestGenerateMarkdownWith_IgnoredLineSitsBelowCoverageNotices(t *testing.T) {
	findings := []parsers.Finding{{Tool: "gitleaks", Severity: "HIGH", File: "a.py", Line: 1, Rule: "r", Message: "m"}}
	out := GenerateMarkdownWith(findings, 3, map[string]int{"HIGH": 1}, []string{"falta historial"}, Options{IgnoredByPath: 2})

	assert.Contains(t, out, "> ℹ️ Se ignoraron 2 hallazgo(s) por ignore_paths.")
	assert.Less(t, strings.Index(out, "Revisión incompleta"), strings.Index(out, "Se ignoraron"))
	assert.Less(t, strings.Index(out, "Se ignoraron"), strings.Index(out, "| Severidad | Hallazgos |"))
}

func TestGenerateMarkdownWith_EverythingIgnoredIsNotAClaimOfNoFindings(t *testing.T) {
	out := GenerateMarkdownWith(nil, 0, map[string]int{}, nil, Options{IgnoredByPath: 3})
	assert.Contains(t, out, "Se ignoraron 3 hallazgo(s)")
	assert.Contains(t, out, "No quedaron hallazgos fuera de ignore_paths.")
	assert.NotContains(t, out, "✅")
	assert.NotContains(t, out, "No se encontraron hallazgos")

	out = GenerateMarkdownWith(nil, 0, map[string]int{}, []string{"n"}, Options{IgnoredByPath: 3})
	assert.Contains(t, out, "No quedaron hallazgos fuera de ignore_paths en lo que se pudo revisar.")
	assert.NotContains(t, out, "✅")
}

func TestGenerateMarkdownWith_NothingIgnoredAddsNothing(t *testing.T) {
	out := GenerateMarkdownWith(nil, 0, map[string]int{}, nil, Options{})
	assert.NotContains(t, out, "ignore_paths")
}

func aged(f parsers.Finding) parsers.Finding {
	f.Preexisting = true
	return f
}

func TestGenerateMarkdown_NoPreexistingKeepsTheLayout(t *testing.T) {
	out := GenerateMarkdown(manyFindings(3, "m"), 0, map[string]int{"CRITICAL": 3}, nil)
	assert.NotContains(t, out, "###")
}

func TestGenerateMarkdown_SplitsNewAndPreexisting(t *testing.T) {
	findings := []parsers.Finding{
		aged(parsers.Finding{Tool: "gitleaks", Severity: "CRITICAL", File: "old.py", Line: 1, Rule: "r", Message: "old", Commit: "aaa"}),
		{Tool: "trivy", Severity: "LOW", File: "go.sum", Rule: "CVE-1", Message: "dep"},
		{Tool: "gitleaks", Severity: "HIGH", File: "new.py", Line: 2, Rule: "r", Message: "new", Commit: "bbb"},
	}
	out := GenerateMarkdown(findings, 5, map[string]int{"CRITICAL": 1, "HIGH": 1, "LOW": 1}, nil)

	iNew := strings.Index(out, "### En este PR")
	iOld := strings.Index(out, "### Claves que ya estaban en el historial")
	require.True(t, iNew >= 0 && iOld > iNew, out)
	assert.Contains(t, out[iOld:], "no son de este PR, pero siguen expuestas y deben revocarse")
	inNew, inOld := out[iNew:iOld], out[iOld:]
	assert.Contains(t, inNew, "new.py:2")
	assert.Contains(t, inNew, "go.sum")
	assert.NotContains(t, inNew, "old.py")
	assert.Contains(t, inOld, "old.py:1")
	assert.NotContains(t, inOld, "new.py")
	assert.Less(t, strings.Index(inNew, "new.py"), strings.Index(inNew, "go.sum"), "severity order within the section")
	assert.Len(t, detailRows(out), 3)
	// The summary still counts everything.
	assert.Contains(t, out, "| CRITICAL | 1 |")
}

func TestGenerateMarkdown_SplitWithOnlyPreexistingSaysThereIsNothingNew(t *testing.T) {
	out := GenerateMarkdown([]parsers.Finding{aged(manyFindings(1, "m")[0])}, 0, map[string]int{"CRITICAL": 1}, nil)

	assert.Contains(t, out, "### En este PR\n\nNo hay hallazgos nuevos en este PR.\n")
	assert.Contains(t, out, "### Claves que ya estaban en el historial")
	assert.Len(t, detailRows(out), 1)
}

func TestGenerateMarkdown_TruncationDropsPreexistingFirst(t *testing.T) {
	// Input order puts the old CRITICAL findings first and the new LOW ones
	// last: neither severity nor input order may save an old one.
	var findings []parsers.Finding
	for _, f := range manyFindings(60, "m") {
		findings = append(findings, aged(f))
	}
	for i := range 60 {
		findings = append(findings, parsers.Finding{Tool: "trivy", Severity: "LOW", File: fmt.Sprintf("new%03d.mod", i), Rule: "CVE", Message: "m"})
	}
	out := GenerateMarkdown(findings, 0, map[string]int{"CRITICAL": 60, "LOW": 60}, nil)

	rows := detailRows(out)
	require.Len(t, rows, maxDetailRows)
	iOld := strings.Index(out, "### Claves que ya estaban")
	require.Greater(t, iOld, 0)
	assert.Equal(t, 60, strings.Count(out[:iOld], "| LOW | trivy |"), "every new finding is kept")
	assert.Equal(t, 40, strings.Count(out[iOld:], "| CRITICAL |"), "the old ones are what is cut")
	assert.Contains(t, out, fmt.Sprintf("Se muestran %d de %d hallazgos", maxDetailRows, 120))
	assert.Contains(t, out, "se omitieron 20 ")
}

func TestGenerateMarkdown_TruncationBySizeKeepsNewAndStaysUnderTheLimit(t *testing.T) {
	big := strings.Repeat("x", 20000)
	var findings []parsers.Finding
	for _, f := range manyFindings(4, big) {
		findings = append(findings, aged(f))
	}
	findings = append(findings,
		parsers.Finding{Tool: "gitleaks", Severity: "LOW", File: "new.py", Line: 1, Rule: "r", Message: big, Commit: "bbb"})
	out := GenerateMarkdown(findings, 0, map[string]int{"CRITICAL": 4, "LOW": 1}, nil)

	assert.LessOrEqual(t, utf8.RuneCountInString(out), maxMarkdownChars)
	assert.Contains(t, out, "new.py:1", "the new finding is kept even though it is the least severe")
	rows := detailRows(out)
	assert.Less(t, len(rows), len(findings))
	assert.Contains(t, out, fmt.Sprintf("Se muestran %d de 5 hallazgos", len(rows)))
}

func TestGenerateMarkdown_NothingOfASectionFitsSaysSo(t *testing.T) {
	big := strings.Repeat("x", 70000)
	findings := []parsers.Finding{
		{Tool: "gitleaks", Severity: "HIGH", File: "new.py", Line: 1, Rule: "r", Message: big},
		aged(parsers.Finding{Tool: "gitleaks", Severity: "HIGH", File: "old.py", Line: 1, Rule: "r", Message: "old"}),
	}
	out := GenerateMarkdown(findings, 0, map[string]int{"HIGH": 2}, nil)

	assert.LessOrEqual(t, utf8.RuneCountInString(out), maxMarkdownChars)
	assert.Contains(t, out, "No se muestran por el límite de tamaño")
	assert.Contains(t, out, "se omitieron 2 ")
}

func TestGenerateMarkdownWith_AcceptedLinesSitNextToTheIgnoredOne(t *testing.T) {
	findings := []parsers.Finding{{Tool: "gitleaks", Severity: "HIGH", File: "a.py", Line: 1, Rule: "r", Message: "m"}}
	out := GenerateMarkdownWith(findings, 3, map[string]int{"HIGH": 1}, []string{"falta historial"},
		Options{IgnoredByPath: 2, Accepted: 4, AcceptedExpired: 1})

	assert.Contains(t, out, "> ℹ️ 4 hallazgo(s) aceptado(s) en .pipelineguard-accepted.yml.")
	assert.Contains(t, out, "> ℹ️ 1 aceptación(es) de .pipelineguard-accepted.yml venció(ieron): sus hallazgos vuelven a aparecer.")
	assert.Less(t, strings.Index(out, "Se ignoraron"), strings.Index(out, "aceptado(s)"))
	assert.Less(t, strings.Index(out, "aceptado(s)"), strings.Index(out, "| Severidad | Hallazgos |"))
}

func TestGenerateMarkdownWith_EverythingAcceptedIsNotAClaimOfNoFindings(t *testing.T) {
	for opts, want := range map[Options]string{
		{Accepted: 2}:                   "No quedaron hallazgos fuera de lo aceptado en .pipelineguard-accepted.yml.",
		{Accepted: 2, IgnoredByPath: 1}: "No quedaron hallazgos fuera de ignore_paths ni de lo aceptado en .pipelineguard-accepted.yml.",
	} {
		out := GenerateMarkdownWith(nil, 0, map[string]int{}, nil, opts)
		assert.Contains(t, out, want)
		assert.NotContains(t, out, "✅")
		assert.NotContains(t, out, "No se encontraron hallazgos")

		out = GenerateMarkdownWith(nil, 0, map[string]int{}, []string{"n"}, opts)
		assert.Contains(t, out, strings.TrimSuffix(want, ".")+" en lo que se pudo revisar.")
		assert.NotContains(t, out, "✅")
	}
}

func TestGenerateMarkdownWith_NothingAcceptedAddsNothing(t *testing.T) {
	out := GenerateMarkdownWith(nil, 0, map[string]int{}, nil, Options{})
	assert.NotContains(t, out, "aceptad")
	assert.Contains(t, out, "✅ No se encontraron hallazgos.")
}
