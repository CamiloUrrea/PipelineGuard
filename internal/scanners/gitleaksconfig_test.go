package scanners

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeGitleaksConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitleaks.toml"), []byte(content), 0o600))
	return dir
}

func TestGitleaksConfigProblem(t *testing.T) {
	for name, tc := range map[string]struct {
		toml    string
		problem bool
	}{
		"only an allowlist":                      {"[allowlist]\npaths = ['''docs/''']\n", true},
		"allowlist with a rules-looking comment": {"# [[rules]]\n# useDefault = true\n[allowlist]\npaths = ['''x''']\n", true},
		"empty":                                  {"", true},
		"only comments":                          {"# nothing here\n", true},
		"extend without anything":                {"[extend]\n[allowlist]\npaths = ['''x''']\n", true},
		"extend useDefault false":                {"[extend]\nuseDefault = false\n", true},
		"useDefault outside extend":              {"useDefault = true\n", true},
		"useDefault in other section":            {"[extend]\n[allowlist]\nuseDefault = true\n", true},
		"rules":                                  {"[[rules]]\nid = \"x\"\nregex = '''x'''\n", false},
		"rules with spaces":                      {"[[ rules ]]\nid = \"x\"\n", false},
		"rules after allowlist":                  {"[allowlist]\npaths = ['''x''']\n[[rules]]\nid='x'\n", false},
		"extend useDefault":                      {"[extend]\nuseDefault = true\n", false},
		"extend usedefault any case":             {"[extend]\nusedefault=true # keep them\n", false},
		"extend path":                            {"[extend]\npath = \"base.toml\"\n", false},
		"dotted extend":                          {"extend.useDefault = true\n", false},
		"inline extend":                          {"extend = { useDefault = true }\n", false},
		"CRLF":                                   {"[extend]\r\nuseDefault = true\r\n", false},
		"hash inside a string":                   {"[extend]\npath = \"a#b.toml\"\n", false},
		"title only, has rules":                  {"title = \"x\"\n[[rules]]\nid = 'a'\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := GitleaksConfigProblem(writeGitleaksConfig(t, tc.toml))
			if tc.problem {
				require.ErrorIs(t, err, ErrGitleaksConfigWithoutRules)
				assert.Contains(t, err.Error(), "useDefault = true")
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestGitleaksConfigProblem_NothingToCheck(t *testing.T) {
	assert.NoError(t, GitleaksConfigProblem(t.TempDir()), "no file: gitleaks uses its defaults")

	// A directory with that name cannot be read: gitleaks will report it.
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".gitleaks.toml"), 0o755))
	assert.NoError(t, GitleaksConfigProblem(dir))

	// A file bigger than the limit is left to gitleaks.
	big := writeGitleaksConfig(t, strings.Repeat("# x\n", maxGitleaksConfigSize/4+10))
	assert.NoError(t, GitleaksConfigProblem(big))
}

func TestGitleaksConfigProblem_SkippedWhenAnotherConfigIsGiven(t *testing.T) {
	dir := writeGitleaksConfig(t, "[allowlist]\npaths = ['''x''']\n")
	require.Error(t, GitleaksConfigProblem(dir))

	t.Setenv("GITLEAKS_CONFIG", "/somewhere/else.toml")
	assert.NoError(t, GitleaksConfigProblem(dir))
	t.Setenv("GITLEAKS_CONFIG", "")
	require.Error(t, GitleaksConfigProblem(dir))
	t.Setenv("GITLEAKS_CONFIG_TOML", "[[rules]]")
	assert.NoError(t, GitleaksConfigProblem(dir))
}
