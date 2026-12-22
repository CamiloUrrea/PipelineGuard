package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/config"
	"pipelineguard/internal/orchestrator"
)

const typoConfig = "fail_treshold: HIGH\nscanners:\n  gitleks: false\n"

func TestLoadConfigWarning_WarnsAndStillLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), defaultConfigPath)
	require.NoError(t, os.WriteFile(path, []byte(typoConfig), 0o644))
	var stderr bytes.Buffer

	cfg, err := loadConfigWarning(&stderr)(path)

	require.NoError(t, err, "compatibility: an unknown key is never an error")
	assert.Equal(t, config.DefaultConfig(), cfg)
	assert.Contains(t, stderr.String(), "¿Quisiste decir `fail_threshold`?")
	assert.Contains(t, stderr.String(), "línea 3")
}

func TestRunApp_WarnsAboutUnknownKeysOnStderrOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), defaultConfigPath)
	require.NoError(t, os.WriteFile(path, []byte(typoConfig), 0o644))
	var stdout, stderr bytes.Buffer

	code := runApp(path, "out.sarif", loadConfigWarning(&stderr),
		func(config.Config) (orchestrator.Result, error) { return orchestrator.Result{Markdown: "report"}, nil },
		func(string, []byte) error { return nil }, &stdout, &stderr)

	assert.Equal(t, 0, code)
	assert.Equal(t, "report\n", stdout.String(), "stdout is the PR comment")
	assert.Contains(t, stderr.String(), "fail_treshold")
}

func TestOpenProject_WarnsAboutUnknownKeys(t *testing.T) {
	dir := newGitRepo(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, defaultConfigPath), []byte("ignore_path: [a/]\n"), 0o644))
	var stderr bytes.Buffer

	_, ok := openProject(defaultConfigPath, time.Now(), &stderr)

	require.True(t, ok, stderr.String())
	assert.Contains(t, stderr.String(), "¿Quisiste decir `ignore_paths`?")
}

func TestOpenProject_KnownKeysAreQuiet(t *testing.T) {
	dir := newGitRepo(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, defaultConfigPath), []byte(configTemplate), 0o644))
	var stderr bytes.Buffer

	_, ok := openProject(defaultConfigPath, time.Now(), &stderr)

	require.True(t, ok)
	assert.Empty(t, stderr.String())
}

func TestWarnGitleaksConfig(t *testing.T) {
	t.Setenv("GITLEAKS_CONFIG", "")
	t.Setenv("GITLEAKS_CONFIG_TOML", "")
	dir := t.TempDir()
	var stderr bytes.Buffer
	warnGitleaksConfig(dir, &stderr)
	assert.Empty(t, stderr.String(), "no file, nothing to say")

	require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitleaks.toml"), []byte("[allowlist]\npaths = ['x']\n"), 0o600))
	warnGitleaksConfig(dir, &stderr)
	assert.Contains(t, stderr.String(), "useDefault = true")
}
