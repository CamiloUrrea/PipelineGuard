package scanners

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/orchestrator"
)

// fakeScannerEnv, when set, turns the test binary itself into a fake scanner
// that just sleeps (see TestMain). The timeout tests point gitleaksBinary /
// trivyBinary at os.Executable() and set this variable, so the "hung scanner"
// is a real child process on every OS — no shell, no `sleep` binary needed.
const fakeScannerEnv = "PIPELINEGUARD_FAKE_SCANNER_SLEEP"

// fakeStderrEnv, when set, turns the test binary into a fake scanner that writes
// an empty report (`[]`), logs the variable's value to stderr and exits 0, like
// gitleaks does when git fails.
const fakeStderrEnv = "PIPELINEGUARD_FAKE_SCANNER_STDERR"

func TestMain(m *testing.M) {
	if d, err := time.ParseDuration(os.Getenv(fakeScannerEnv)); err == nil {
		time.Sleep(d)
		os.Exit(0)
	}
	if msg := os.Getenv(fakeStderrEnv); msg != "" {
		for i, arg := range os.Args {
			if arg == "--report-path" {
				_ = os.WriteFile(os.Args[i+1], []byte("[]\n"), 0o600)
			}
		}
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Compile-time check that both real scanners satisfy orchestrator.ScannerFunc.
var (
	_ orchestrator.ScannerFunc = RunGitleaks
	_ orchestrator.ScannerFunc = RunTrivy
)

func TestIsExecutionFailure_NoError(t *testing.T) {
	assert.False(t, isExecutionFailure(nil, false))
	assert.False(t, isExecutionFailure(nil, true))
}

func TestIsExecutionFailure_BinaryNotFound(t *testing.T) {
	notFound := &exec.Error{Name: "gitleaks", Err: exec.ErrNotFound}

	// The process never started: always a real failure, regardless of the file.
	assert.True(t, isExecutionFailure(notFound, false))
	assert.True(t, isExecutionFailure(notFound, true))
}

func TestIsExecutionFailure_NonZeroExitWithReport(t *testing.T) {
	// gitleaks exits 1 because it found leaks, but it still wrote the report.
	exitErr := &exec.ExitError{}

	assert.False(t, isExecutionFailure(exitErr, true),
		"non-zero exit + report content = findings, not a failure")
}

func TestIsExecutionFailure_NonZeroExitWithoutReport(t *testing.T) {
	// Ran, exited non-zero, and produced nothing: a genuine failure.
	exitErr := &exec.ExitError{}

	assert.True(t, isExecutionFailure(exitErr, false),
		"non-zero exit + empty report = real failure")
}

func TestIsExecutionFailure_OtherError(t *testing.T) {
	// Setup / I/O / timeout errors are always failures.
	assert.True(t, isExecutionFailure(errors.New("context deadline exceeded"), true))
	assert.True(t, isExecutionFailure(errors.New("some i/o error"), false))
}

func TestRunGitleaks_BinaryNotInPath(t *testing.T) {
	restore := gitleaksBinary
	gitleaksBinary = "pipelineguard-nonexistent-gitleaks-xyz"
	t.Cleanup(func() { gitleaksBinary = restore })

	out, err := RunGitleaks()

	require.Error(t, err)
	assert.Nil(t, out)
	assert.Contains(t, err.Error(), "gitleaks")
	assert.Contains(t, err.Error(), "PATH")
	assert.Contains(t, err.Error(), "github.com/gitleaks/gitleaks")
}

func TestRunTrivy_BinaryNotInPath(t *testing.T) {
	restore := trivyBinary
	trivyBinary = "pipelineguard-nonexistent-trivy-xyz"
	t.Cleanup(func() { trivyBinary = restore })

	out, err := RunTrivy()

	require.Error(t, err)
	assert.Nil(t, out)
	assert.Contains(t, err.Error(), "trivy")
	assert.Contains(t, err.Error(), "PATH")
	assert.Contains(t, err.Error(), "github.com/aquasecurity/trivy")
}

func TestIsExecutionFailure_Timeout(t *testing.T) {
	timeoutErr := fmt.Errorf("timeout: gitleaks did not finish within 10ms: %w", context.DeadlineExceeded)

	// A killed-on-timeout scan is always a failure, even if a partial report
	// was written before the kill.
	assert.True(t, isExecutionFailure(timeoutErr, true))
	assert.True(t, isExecutionFailure(timeoutErr, false))
}

// useHangingScanner points *binary at the test executable, which (via TestMain
// and fakeScannerEnv) sleeps for sleepFor, and shrinks scanTimeout to timeout.
func useHangingScanner(t *testing.T, binary *string, sleepFor, timeout time.Duration) {
	t.Helper()

	self, err := os.Executable()
	require.NoError(t, err)

	restoreBinary, restoreTimeout := *binary, scanTimeout
	*binary = self
	scanTimeout = timeout
	t.Cleanup(func() {
		*binary = restoreBinary
		scanTimeout = restoreTimeout
	})
	t.Setenv(fakeScannerEnv, sleepFor.String())
}

func TestRunGitleaks_Timeout(t *testing.T) {
	const sleepFor = 30 * time.Second
	useHangingScanner(t, &gitleaksBinary, sleepFor, 10*time.Millisecond)

	start := time.Now()
	out, err := RunGitleaks()
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.Nil(t, out)
	assert.Contains(t, err.Error(), "timeout")
	assert.Contains(t, err.Error(), "gitleaks")
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, elapsed, sleepFor/2, "RunGitleaks must return on timeout, not wait for the scanner")
}

func TestRunTrivy_Timeout(t *testing.T) {
	const sleepFor = 30 * time.Second
	useHangingScanner(t, &trivyBinary, sleepFor, 10*time.Millisecond)

	start := time.Now()
	out, err := RunTrivy()
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.Nil(t, out)
	assert.Contains(t, err.Error(), "timeout")
	assert.Contains(t, err.Error(), "trivy")
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, elapsed, sleepFor/2, "RunTrivy must return on timeout, not wait for the scanner")
}

func TestGitleaksArgs(t *testing.T) {
	assert.Equal(t,
		[]string{"detect", "--log-opts=--all", "--redact", "--report-format", "json", "--report-path", "/tmp/r.json", "--no-banner"},
		gitleaksArgs("--all")("/tmp/r.json"))
}

func TestHistoryLogOpts(t *testing.T) {
	assert.Equal(t, "--full-history --all --diff-filter=tuxdb", historyLogOpts(false))
	assert.Contains(t, historyLogOpts(true), "--full-history --all --diff-filter=tuxdb --remerge-diff")
}

func TestHasRemergeDiff(t *testing.T) {
	for version, want := range map[string]bool{
		"git version 2.34.1":                 false,
		"git version 2.35.0":                 true,
		"git version 2.56.1":                 true,
		"git version 3.0.0":                  true,
		"git version 2.39.5 (Apple Git-154)": true,
		"git version 2.47.0.windows.2":       true,
		"git version 1.99.0":                 false,
		"":                                   false,
		"something else":                     false,
	} {
		assert.Equal(t, want, hasRemergeDiff(version), version)
	}
}

func TestTrivyArgs_VulnScannerOnly(t *testing.T) {
	// --scanners vuln: trivy's own secret scanner would duplicate gitleaks.
	assert.Equal(t,
		[]string{"fs", "--scanners", "vuln", "--format", "json", "--output", "/tmp/r.json", "."},
		trivyArgs("/tmp/r.json"))
}

func TestRunGitleaks_GitFailureIsNotZeroFindings(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	restore := gitleaksBinary
	gitleaksBinary = self
	t.Cleanup(func() { gitleaksBinary = restore })

	t.Setenv(fakeStderrEnv, "ERR [git] fatal: not a git repository\nERR error=\"stderr is not empty\"")
	out, err := RunGitleaks()
	require.Error(t, err, "exit 0 and an empty report, but git failed")
	assert.Nil(t, out)
	assert.Contains(t, err.Error(), "not a git repository", "the user needs git's own message")

	t.Setenv(fakeStderrEnv, "INF no leaks found")
	out, err = RunGitleaks()
	require.NoError(t, err, "ordinary logs are not a failure")
	assert.JSONEq(t, "[]", string(out))
}

func TestGitleaksDiffArgs_AlwaysRedacts(t *testing.T) {
	assert.Equal(t,
		[]string{"git", "--pre-commit", "--redact", "--report-format", "json", "--report-path", "/tmp/r.json", "--no-banner", "--staged"},
		gitleaksDiffArgs("--staged")("/tmp/r.json"))
}

func TestGitleaksGitEnv_KeepsExistingGitConfig(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "2")
	env := gitleaksGitEnv()
	assert.Contains(t, env, "GIT_CONFIG_KEY_2=core.safecrlf")
	assert.Contains(t, env, "GIT_CONFIG_VALUE_2=false")
	// Existing entries 0 and 1 are never overwritten.
	for _, e := range env {
		assert.NotContains(t, e, "GIT_CONFIG_KEY_0=")
		assert.NotContains(t, e, "GIT_CONFIG_KEY_1=")
	}
	t.Setenv("GIT_CONFIG_COUNT", "")
	assert.Contains(t, gitleaksGitEnv(), "GIT_CONFIG_KEY_0=core.safecrlf")
}

func TestGitleaksGitEnv_TurnsColourOff(t *testing.T) {
	// With color.diff=always git colours the diff and gitleaks finds nothing.
	t.Setenv("GIT_CONFIG_COUNT", "") // the positions below assume no other entries
	env := strings.Join(gitleaksGitEnv(), "\n")
	assert.Contains(t, env, "=color.ui\n")
	assert.Contains(t, env, "=color.diff\n")
	assert.Contains(t, env, "GIT_CONFIG_VALUE_1=false")
	assert.Contains(t, env, "GIT_CONFIG_VALUE_2=false")
}

// gitInDir initialises a repository with the given object format in a new dir
// and makes it the current directory.
func gitInDir(t *testing.T, format string) {
	t.Helper()
	dir := t.TempDir()
	out, err := exec.Command("git", "init", "-q", "--object-format="+format, dir).CombinedOutput()
	if err != nil {
		t.Skipf("git cannot init a %s repository: %s", format, out)
	}
	t.Chdir(dir)
}

func TestEmptyTreeID(t *testing.T) {
	// Fixed by git for each object format; the repository has no commits.
	for format, want := range map[string]string{
		"sha1":   "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
		"sha256": "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
	} {
		gitInDir(t, format)
		assert.Equal(t, want, emptyTreeID(), format)
		assert.Contains(t, gitleaksGitEnv(), "GIT_ATTR_SOURCE="+want, format)
	}
}

func TestEmptyTreeID_GitFailureLeavesTheVariableOut(t *testing.T) {
	// git hash-object also works outside a repository (with SHA-1), so make git
	// itself unavailable.
	t.Setenv("PATH", t.TempDir())
	assert.Empty(t, emptyTreeID())
	for _, e := range gitleaksGitEnv() {
		assert.NotContains(t, e, "GIT_ATTR_SOURCE", "left out so gitleaks fails as it does today")
	}
}

func TestStripANSI(t *testing.T) {
	assert.Equal(t, "7:08PM ERR boom", stripANSI("\x1b[90m7:08PM\x1b[0m \x1b[31mERR\x1b[0m boom"))
	assert.Equal(t, "link", stripANSI("\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x07"))
	assert.Equal(t, "plain", stripANSI("plain"))
}

func TestRunGitleaks_ErrorsHaveNoANSICodes(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	restore := gitleaksBinary
	gitleaksBinary = self
	t.Cleanup(func() { gitleaksBinary = restore })

	t.Setenv(fakeStderrEnv, "\x1b[90m7:08PM\x1b[0m \x1b[31mERR\x1b[0m error=\"stderr is not empty\"")
	_, err = RunGitleaks()
	require.Error(t, err, "the marker must still be found behind the colours")
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), "7:08PM ERR")
}
