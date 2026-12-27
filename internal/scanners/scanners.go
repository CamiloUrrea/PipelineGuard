// Package scanners provides the real implementations of
// orchestrator.ScannerFunc: they locate the gitleaks / trivy binary on PATH,
// run it against the current directory, and return the raw JSON report bytes.
//
// The unit tests of this package never run the real binaries. That is covered by
// the integration tests in cmd/pipelineguard (build tag "integration"), which
// need gitleaks and trivy installed and run in their own CI job.
package scanners

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Binary names are package variables so tests can point them at a name that is
// guaranteed not to be on PATH. Production code never reassigns them.
var (
	gitleaksBinary = "gitleaks"
	trivyBinary    = "trivy"
)

// scanTimeout bounds how long a single scanner run may take; a hung scanner is
// killed instead of hanging pipelineguard (and the CI job) indefinitely. It is
// a package variable, like the binary names above, so tests can shrink it.
var scanTimeout = 5 * time.Minute

// scanWaitDelay is how long cmd.Wait keeps waiting for the scanner's I/O after
// the process was killed on timeout. Without it, a child process that inherited
// stderr could keep the pipe open and defeat the timeout.
const scanWaitDelay = 5 * time.Second

// RunGitleaks runs gitleaks against the current directory and returns the raw
// JSON report bytes. It satisfies orchestrator.ScannerFunc.
//
// Command: `gitleaks detect --log-opts=<see historyLogOpts> --redact
// --report-format json --report-path <tmp> --no-banner`. `--redact` keeps the secret itself out
// of the temp report: PipelineGuard never needs its value. gitleaks exits non-zero simply because it found
// leaks, so a non-zero exit with a populated report file is treated as success —
// see isExecutionFailure.
func RunGitleaks() ([]byte, error) {
	return runGitleaks(gitleaksArgs(historyLogOpts(mergesSupported())))
}

// RunGitleaksStaged scans the changes staged for the next commit.
func RunGitleaksStaged() ([]byte, error) {
	return runGitleaks(gitleaksDiffArgs("--staged"))
}

// RunGitleaksWorktree scans the changes that are not staged. git compares the
// files with indexFile, so files marked there as "intent to add" are scanned
// whole (see gitrepo.Repo.WorktreeIndex). It must run at the repository root.
func RunGitleaksWorktree(indexFile string) ([]byte, error) {
	return runGitleaks(gitleaksDiffArgs(), "GIT_INDEX_FILE="+indexFile)
}

// RunGitleaksLog scans only the commits `git log <logOpts>` lists, e.g. the ones
// a push adds. logOpts must hold nothing but hex object ids and `^` exclusions:
// gitleaks splits it on spaces. It must run at the repository root.
func RunGitleaksLog(logOpts string) ([]byte, error) {
	return runGitleaks(func(reportPath string) []string {
		return []string{
			"git",
			"--log-opts=" + strings.TrimSpace(mergeLogOpts(mergesSupported())+" "+logOpts),
			"--redact",
			"--report-format", "json",
			"--report-path", reportPath,
			"--no-banner",
		}
	})
}

func runGitleaks(buildArgs func(reportPath string) []string, env ...string) ([]byte, error) {
	return runScanner(scannerRun{
		name:        "gitleaks",
		binary:      gitleaksBinary,
		installURL:  "https://github.com/gitleaks/gitleaks",
		buildArgs:   buildArgs,
		checkStderr: gitleaksGitFailure,
		env:         append(env, gitleaksGitEnv()...),
	})
}

// gitleaksGitEnv returns the environment for the git processes gitleaks starts,
// so that what git prints is what gitleaks expects:
//   - core.safecrlf=false turns off git's "CRLF will be replaced by LF"
//     warnings. They go to stderr, and gitleaks stops scanning as soon as git
//     writes anything there.
//   - color.ui=false and color.diff=false: with "always" in the user's
//     configuration git colours the diff, gitleaks understands nothing and
//     reports no findings.
//   - log.showRoot=true: with "false" git prints no diff for the first commit,
//     so its secrets are missed without a word.
//   - log.showSignature=false: with "true" git writes signature checks between
//     the commits, or to stderr, which stops the scan.
//   - core.attributesFile=<null device> (not on Windows): a global attributes
//     file with `-diff` or a textconv driver hides file contents.
//   - GIT_ATTR_SOURCE=<empty tree> makes git ignore the repository's
//     .gitattributes for the same reason (git 2.43 or newer; older versions
//     ignore the variable). git still detects real binaries by content.
//
// The configuration is appended to whatever was already passed through
// GIT_CONFIG_COUNT instead of replacing it.
func gitleaksGitEnv() []string {
	entries := [][2]string{
		{"core.safecrlf", "false"},
		{"color.ui", "false"},
		{"color.diff", "false"},
		{"log.showRoot", "true"},
		{"log.showSignature", "false"},
	}
	// Not on Windows: "NUL" as a config file has not been checked there, and a
	// git warning would stop every scan.
	if runtime.GOOS != "windows" {
		entries = append(entries, [2]string{"core.attributesFile", os.DevNull})
	}
	env := gitConfigEnv(entries)
	if id := emptyTreeID(); id != "" {
		env = append(env, "GIT_ATTR_SOURCE="+id)
	}
	return env
}

// gitConfigEnv returns the GIT_CONFIG_* variables for key/value pairs, after any
// configuration already in the environment.
func gitConfigEnv(entries [][2]string) []string {
	n, err := strconv.Atoi(os.Getenv("GIT_CONFIG_COUNT"))
	if err != nil || n < 0 {
		n = 0
	}
	env := []string{fmt.Sprintf("GIT_CONFIG_COUNT=%d", n+len(entries))}
	for i, e := range entries {
		env = append(env,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", n+i, e[0]),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", n+i, e[1]))
	}
	return env
}

// emptyTreeID returns the id of the empty tree for the object format of the
// repository in the current directory (SHA-1 and SHA-256 differ), or "" when
// git cannot tell, for instance outside a repository. It writes nothing. Stdin
// is an empty reader and not /dev/null, which does not exist on Windows.
func emptyTreeID() string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "hash-object", "-t", "tree", "--stdin")
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(out))
	if (len(id) != 40 && len(id) != 64) || strings.Trim(id, "0123456789abcdef") != "" {
		return ""
	}
	return id
}

// gitleaksDiffArgs returns a builder for `gitleaks git --pre-commit`, which
// scans `git diff` instead of the history.
func gitleaksDiffArgs(extra ...string) func(reportPath string) []string {
	return func(reportPath string) []string {
		return append([]string{
			"git", "--pre-commit",
			"--redact",
			"--report-format", "json",
			"--report-path", reportPath,
			"--no-banner",
		}, extra...)
	}
}

// gitleaksGitFailureMarker is the error gitleaks logs when the git process it
// reads from wrote to stderr.
const gitleaksGitFailureMarker = "stderr is not empty"

// gitleaksGitFailure detects a scan cut short because git failed. gitleaks
// (checked with 8.30.1) only logs that error: it still writes a valid report,
// `[]` if nothing was read yet, and exits 0. Trusting it would turn "could not
// read the repository" into "0 findings".
func gitleaksGitFailure(stderr string) error {
	if strings.Contains(stderr, gitleaksGitFailureMarker) {
		return errors.New("git no pudo leer el repositorio, así que el escaneo quedó incompleto")
	}
	return nil
}

// gitleaksArgs returns a builder for `gitleaks detect` over `git log <logOpts>`.
func gitleaksArgs(logOpts string) func(reportPath string) []string {
	return func(reportPath string) []string {
		return []string{
			"detect",
			"--log-opts=" + logOpts,
			"--redact",
			"--report-format", "json",
			"--report-path", reportPath,
			"--no-banner",
		}
	}
}

// historyLogOpts returns the `git log` options for the whole history: the ones
// gitleaks 8.30.1 uses by default, plus mergeLogOpts.
func historyLogOpts(merges bool) string {
	return strings.TrimSpace("--full-history --all --diff-filter=tuxdb " + mergeLogOpts(merges))
}

// mergeLogOpts returns the options that make `git log` show what a merge commit
// changed by itself, such as a conflict resolution. By default git shows nothing
// for a merge, so a secret added there would never be seen.
//
// With --remerge-diff the header of a conflicted file has an extra line that
// gitleaks cannot parse, and it reports the path with git's prefix. The "./"
// prefix keeps that path unambiguous; parsers.ParseGitleaks removes it.
func mergeLogOpts(merges bool) string {
	if !merges {
		return ""
	}
	return "--remerge-diff --src-prefix=./ --dst-prefix=./"
}

// mergesSupported reports whether the installed git has --remerge-diff (2.35).
// When it cannot tell, the answer is no: an unknown option would make every scan
// fail.
func mergesSupported() bool {
	out, err := exec.Command("git", "version").Output()
	return err == nil && hasRemergeDiff(string(out))
}

func hasRemergeDiff(version string) bool {
	var major, minor int
	if _, err := fmt.Sscanf(version, "git version %d.%d", &major, &minor); err != nil {
		return false
	}
	return major > 2 || major == 2 && minor >= 35
}

// RunTrivy runs a trivy filesystem scan against the current directory and
// returns the raw JSON report bytes. It satisfies orchestrator.ScannerFunc.
//
// Command: `trivy fs --scanners vuln --format json --output <tmp> .`.
// `--scanners vuln` turns off trivy's own secret scanner, which `trivy fs`
// runs by default: it duplicates gitleaks and its results were discarded
// anyway (only Results[].Vulnerabilities is parsed).
// By default trivy exits 0 whether or not it finds vulnerabilities, so any
// non-zero exit here is a real failure unless a report was still produced.
func RunTrivy() ([]byte, error) {
	return runTrivy(trivyArgs)
}

// RunTrivyLocal is RunTrivy for a developer's machine. trivy's telemetry and
// version check are always off. With offline, trivy makes no network request at
// all and uses the vulnerability database it already has; it fails if there is
// none.
func RunTrivyLocal(offline bool) ([]byte, error) {
	args := trivyArgs
	if offline {
		args = func(reportPath string) []string {
			return append([]string{"fs", "--skip-db-update", "--skip-java-db-update", "--offline-scan"}, trivyArgs(reportPath)[1:]...)
		}
	}
	// Environment variables instead of flags: older trivy versions ignore them,
	// while an unknown flag would make the scan fail.
	return runTrivy(args, "TRIVY_DISABLE_TELEMETRY=true", "TRIVY_SKIP_VERSION_CHECK=true")
}

func runTrivy(buildArgs func(reportPath string) []string, env ...string) ([]byte, error) {
	return runScanner(scannerRun{
		name:       "trivy",
		binary:     trivyBinary,
		installURL: "https://github.com/aquasecurity/trivy",
		buildArgs:  buildArgs,
		env:        env,
	})
}

// trivyArgs builds the trivy command-line arguments for reportPath.
func trivyArgs(reportPath string) []string {
	return []string{
		"fs",
		"--scanners", "vuln",
		"--format", "json",
		"--output", reportPath,
		".",
	}
}

// ErrNotInstalled is wrapped by the error returned when a scanner is not on PATH.
var ErrNotInstalled = errors.New("no encontrado en PATH")

// scannerRun describes one execution of a scanner.
type scannerRun struct {
	name, binary, installURL string
	buildArgs                func(reportPath string) []string
	// checkStderr, when not nil, can still reject a run that looks successful,
	// for scanners that only log some failures.
	checkStderr func(stderr string) error
	// env is added to the current environment.
	env []string
}

// runScanner is the shared body of RunGitleaks/RunTrivy: locate the binary, give
// the scanner a temp file to write its JSON report to, run it, and use
// isExecutionFailure to decide whether a non-zero exit was a real failure or
// just "findings were found".
func runScanner(run scannerRun) ([]byte, error) {
	name := run.name
	if _, err := exec.LookPath(run.binary); err != nil {
		return nil, fmt.Errorf("%s %w: instálalo desde %s", name, ErrNotInstalled, run.installURL)
	}

	// Reserve a temp file for the scanner to write its JSON report to. Writing
	// to a file is more reliable than capturing stdout, which can interleave
	// log lines with the JSON.
	reportFile, err := os.CreateTemp("", "pipelineguard-"+name+"-*.json")
	if err != nil {
		return nil, fmt.Errorf("creating temp report file for %s: %w", name, err)
	}
	reportPath := reportFile.Name()
	// The scanner opens reportPath by name; we only needed CreateTemp to
	// reserve it. Close our handle now; always remove the file at the end.
	_ = reportFile.Close()
	defer func() { _ = os.Remove(reportPath) }()

	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()

	var stderrBuf strings.Builder
	cmd := exec.CommandContext(ctx, run.binary, run.buildArgs(reportPath)...)
	cmd.Env = append(os.Environ(), run.env...)
	cmd.Stderr = &stderrBuf
	cmd.WaitDelay = scanWaitDelay
	runErr := cmd.Run()
	// The scanners colour their logs; the codes would show up in our errors.
	stderr := stripANSI(stderrBuf.String())

	// When the deadline fires, CommandContext kills the process and Run returns
	// a bare "signal: killed" / exit error. Replace it with an explicit timeout
	// error (wrapping context.DeadlineExceeded) so the cause is unambiguous.
	if runErr != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		runErr = fmt.Errorf("timeout: %s did not finish within %s: %w",
			name, scanTimeout, context.DeadlineExceeded)
	}

	reportBytes, readErr := os.ReadFile(reportPath)
	hasContent := readErr == nil && len(strings.TrimSpace(string(reportBytes))) > 0

	if isExecutionFailure(runErr, hasContent) {
		return nil, fmt.Errorf("running %s failed: %w (stderr: %s)",
			name, runErr, strings.TrimSpace(stderr))
	}

	if run.checkStderr != nil {
		if err := run.checkStderr(stderr); err != nil {
			return nil, fmt.Errorf("running %s failed: %w (stderr: %s)",
				name, err, strings.TrimSpace(stderr))
		}
	}

	if readErr != nil {
		return nil, fmt.Errorf("reading %s report file: %w", name, readErr)
	}

	return reportBytes, nil
}

// ansiSequence matches ANSI escape sequences: CSI (colours, cursor moves) and
// OSC (titles, links).
var ansiSequence = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)

func stripANSI(s string) string {
	return ansiSequence.ReplaceAllString(s, "")
}

// isExecutionFailure separates "the process could not run at all" (a real
// error) from "the process ran and exited non-zero" (which, for a scanner like
// gitleaks, just means it found something — not that anything broke).
//
// The exit-code trap: `exit code != 0` does NOT reliably mean failure.
//   - gitleaks exits 1 when it finds leaks.
//   - trivy exits 0 even when it finds vulnerabilities (unless --exit-code is set,
//     which we don't).
//
// So a non-zero exit is only a real failure when the scanner produced no report
// at all.
//
// Returns true when:
//   - runErr is an *exec.Error (binary missing / not executable / permissions —
//     the process never started), or
//   - runErr is an *exec.ExitError (ran, exited non-zero) AND no report content
//     was produced, or
//   - runErr wraps context.DeadlineExceeded (the scan hit scanTimeout and was
//     killed) — even if a partial report was written, it cannot be trusted, or
//   - runErr is any other non-nil error (command setup, I/O).
//
// Returns false when runErr is nil, or when the process exited non-zero but a
// non-empty report file exists.
func isExecutionFailure(runErr error, reportFileHasContent bool) bool {
	if runErr == nil {
		return false
	}

	if errors.Is(runErr, context.DeadlineExceeded) {
		return true
	}

	var execErr *exec.Error
	if errors.As(runErr, &execErr) {
		return true
	}

	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return !reportFileHasContent
	}

	return true
}
