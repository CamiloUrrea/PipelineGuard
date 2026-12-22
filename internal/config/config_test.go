package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/scoring"
)

// writeConfig writes content to a temp file and returns its path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".pipelineguard.yml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestLoad_MissingFileReturnsDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist.yml")

	cfg, err := Load(path)

	require.NoError(t, err)
	assert.Equal(t, DefaultConfig(), cfg)
}

func TestLoad_FullYAMLOverridesEveryField(t *testing.T) {
	path := writeConfig(t, `
scanners:
  gitleaks: false
  trivy: false
  semgrep: true
enforce: true
fail_threshold: HIGH
fail_on: new
ignore_paths:
  - "**/vendor/**"
  - "**/testdata/**"
severity_weights:
  CRITICAL: 100
  HIGH: 50
  MEDIUM: 20
  LOW: 10
  INFO: 5
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	want := Config{
		Scanners: ScannersConfig{
			Gitleaks: false,
			Trivy:    false,
			Semgrep:  true,
		},
		Enforce:       true,
		FailThreshold: "HIGH",
		FailOn:        "new",
		IgnorePaths:   []string{"**/vendor/**", "**/testdata/**"},
		SeverityWeights: map[string]int{
			"CRITICAL": 100,
			"HIGH":     50,
			"MEDIUM":   20,
			"LOW":      10,
			"INFO":     5,
		},
	}
	assert.Equal(t, want, cfg)
}

func TestLoad_PartialYAMLKeepsDefaults(t *testing.T) {
	path := writeConfig(t, "enforce: true\n")

	cfg, err := Load(path)
	require.NoError(t, err)

	want := DefaultConfig()
	want.Enforce = true
	assert.Equal(t, want, cfg)
}

// TestLoad_NestedScannerMergePreservesDefaults empirically checks that setting a
// single key under `scanners` does not wipe the sibling keys' defaults.
func TestLoad_NestedScannerMergePreservesDefaults(t *testing.T) {
	path := writeConfig(t, `
scanners:
  gitleaks: false
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	assert.False(t, cfg.Scanners.Gitleaks, "explicitly set to false")
	assert.True(t, cfg.Scanners.Trivy, "unset key must keep its default (true)")
	assert.False(t, cfg.Scanners.Semgrep, "unset key must keep its default (false)")

	// Everything outside the scanners block is untouched.
	want := DefaultConfig()
	want.Scanners.Gitleaks = false
	assert.Equal(t, want, cfg)
}

// TestLoad_SeverityWeightsMergePreservesDefaults empirically checks that setting
// a single severity weight does not drop the other default weights.
func TestLoad_SeverityWeightsMergePreservesDefaults(t *testing.T) {
	path := writeConfig(t, `
severity_weights:
  CRITICAL: 20
`)

	cfg, err := Load(path)
	require.NoError(t, err)

	assert.Equal(t, 20, cfg.SeverityWeights["CRITICAL"], "explicitly overridden")
	assert.Equal(t, scoring.DefaultSeverityWeights["HIGH"], cfg.SeverityWeights["HIGH"])
	assert.Equal(t, scoring.DefaultSeverityWeights["MEDIUM"], cfg.SeverityWeights["MEDIUM"])
	assert.Equal(t, scoring.DefaultSeverityWeights["LOW"], cfg.SeverityWeights["LOW"])
	assert.Equal(t, scoring.DefaultSeverityWeights["INFO"], cfg.SeverityWeights["INFO"])
	assert.Len(t, cfg.SeverityWeights, len(scoring.DefaultSeverityWeights))
}

// TestLoad_DefaultSeverityWeightsNotMutated guards against Load corrupting the
// shared scoring.DefaultSeverityWeights map through aliasing.
func TestLoad_DefaultSeverityWeightsNotMutated(t *testing.T) {
	path := writeConfig(t, "severity_weights:\n  CRITICAL: 999\n")

	_, err := Load(path)
	require.NoError(t, err)

	assert.Equal(t, 10, scoring.DefaultSeverityWeights["CRITICAL"],
		"scoring.DefaultSeverityWeights must be unchanged")
}

func TestLoad_InvalidFailThresholdReturnsError(t *testing.T) {
	path := writeConfig(t, `fail_threshold: "BANANA"`)

	_, err := Load(path)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "BANANA")
}

func TestLoad_LowercaseFailThresholdReturnsError(t *testing.T) {
	// Validation is case-sensitive.
	path := writeConfig(t, "fail_threshold: critical\n")

	_, err := Load(path)
	require.Error(t, err)
}

func TestLoad_MalformedYAMLReturnsError(t *testing.T) {
	path := writeConfig(t, "scanners: [this is not: valid: mapping\nenforce: : :\n")

	assert.NotPanics(t, func() {
		_, err := Load(path)
		assert.Error(t, err)
	})
}

func TestLoad_InvalidIgnorePathsReturnsErrorNamingThePattern(t *testing.T) {
	for _, pattern := range []string{"!keep.txt", "[abc", ""} {
		path := writeConfig(t, "ignore_paths:\n  - ok/\n  - '"+pattern+"'\n")

		_, err := Load(path)

		require.Errorf(t, err, "pattern %s", pattern)
		assert.Contains(t, err.Error(), "ignore_paths")
		assert.Contains(t, err.Error(), pattern)
	}
}

func TestLoad_ValidIgnorePathsAreKept(t *testing.T) {
	path := writeConfig(t, "ignore_paths:\n  - testdata/\n  - '**/*.pem'\n")

	cfg, err := Load(path)

	require.NoError(t, err)
	assert.Equal(t, []string{"testdata/", "**/*.pem"}, cfg.IgnorePaths)
}

func TestLoad_FailOn(t *testing.T) {
	cfg, err := Load(writeConfig(t, "enforce: true\n"))
	require.NoError(t, err)
	assert.Equal(t, FailOnAll, cfg.FailOn, "default keeps today's behaviour")
	assert.Equal(t, FailOnAll, DefaultConfig().FailOn)

	for _, v := range []string{"all", "new"} {
		cfg, err := Load(writeConfig(t, "fail_on: "+v+"\n"))
		require.NoError(t, err)
		assert.Equal(t, v, cfg.FailOn)
	}

	for _, v := range []string{"NEW", "old", "''", "true"} {
		_, err := Load(writeConfig(t, "fail_on: "+v+"\n"))
		require.Errorf(t, err, "fail_on: %s", v)
		assert.Contains(t, err.Error(), "fail_on")
	}
}

func TestWarnings_UnknownKeysWithLineAndSuggestion(t *testing.T) {
	path := writeConfig(t, "enforce: true\nfail_treshold: HIGH\nignore_path:\n  - x/\nscanners:\n  gitleks: true\n  trivy: false\nfoo: 1\n")

	got := Warnings(path)

	require.Len(t, got, 4)
	assert.Contains(t, got[0], "línea 2")
	assert.Contains(t, got[0], "`fail_treshold`")
	assert.Contains(t, got[0], "¿Quisiste decir `fail_threshold`?")
	assert.Contains(t, got[1], "línea 3")
	assert.Contains(t, got[1], "¿Quisiste decir `ignore_paths`?")
	assert.Contains(t, got[2], "línea 6")
	assert.Contains(t, got[2], "`scanners.gitleks`")
	assert.Contains(t, got[2], "¿Quisiste decir `scanners.gitleaks`?")
	assert.Contains(t, got[3], "`foo`")
	assert.NotContains(t, got[3], "Quisiste", "nothing known is close to foo")
}

func TestWarnings_KnownKeysAndFreeWeightsAreQuiet(t *testing.T) {
	path := writeConfig(t, "scanners: {gitleaks: true, trivy: true, semgrep: false}\nenforce: false\nfail_threshold: HIGH\nfail_on: new\nignore_paths: [a/]\nseverity_weights:\n  CRITICAL: 10\n  whatever: 1\n")
	assert.Empty(t, Warnings(path))
}

func TestWarnings_NoFileOrBrokenYAMLIsLoadsJob(t *testing.T) {
	assert.Empty(t, Warnings(filepath.Join(t.TempDir(), "missing.yml")))
	assert.Empty(t, Warnings(writeConfig(t, "a: [unclosed\n")))
	assert.Empty(t, Warnings(writeConfig(t, "")))
	assert.Empty(t, Warnings(writeConfig(t, "- a\n- b\n")))
}

func TestWarnings_NeverShowsValuesOrControlCharacters(t *testing.T) {
	path := writeConfig(t, "\"bad\\u001b[31mkey\": supersecretvalue\n")
	got := Warnings(path)
	require.Len(t, got, 1)
	assert.NotContains(t, got[0], "supersecretvalue")
	assert.NotContains(t, got[0], "\x1b")
}

func TestWarnings_LoadStillAcceptsTheFile(t *testing.T) {
	path := writeConfig(t, "fail_treshold: HIGH\n")
	cfg, err := Load(path)
	require.NoError(t, err)
	assert.Equal(t, DefaultConfig(), cfg)
}
