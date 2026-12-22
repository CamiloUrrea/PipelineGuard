package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"pipelineguard/internal/config"
	"pipelineguard/internal/gitrepo"
	"pipelineguard/internal/scanners"
)

type fakePushRepo struct {
	logOpts string
	empty   bool
	err     error
	remote  string
}

func (f *fakePushRepo) Root() (string, error) { return "/repo", nil }
func (f *fakePushRepo) PushRange(remote string, _ []gitrepo.PushRef) (string, bool, error) {
	f.remote = remote
	return f.logOpts, f.empty, f.err
}

const pushLine = "refs/heads/main aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main 0000000000000000000000000000000000000000\n"

const oneLeak = `[{"RuleID":"github-pat","File":"settings.py","StartLine":1,"Commit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Fingerprint":"x"}]`

func prePushRun(t *testing.T, repo *fakePushRepo, cfg config.Config, scan func(string) ([]byte, error), stdin string) (int, string) {
	t.Helper()
	var stderr bytes.Buffer
	deps := prePushDeps{
		repo:       repo,
		loadConfig: func(string) (config.Config, error) { return cfg, nil },
		gitleaks:   scan,
		chdir:      func(string) error { return nil },
	}
	return runPrePush("origin", strings.NewReader(stdin), deps, &stderr), stderr.String()
}

func neverScan(t *testing.T) func(string) ([]byte, error) {
	return func(string) ([]byte, error) { t.Fatal("gitleaks must not run"); return nil, nil }
}

func TestPrePush_NothingNewIsSilent(t *testing.T) {
	code, out := prePushRun(t, &fakePushRepo{empty: true}, config.DefaultConfig(), neverScan(t), pushLine)
	assert.Equal(t, 0, code)
	assert.Empty(t, out)
}

func TestPrePush_CleanScanIsSilentAndGetsTheRange(t *testing.T) {
	var got string
	code, out := prePushRun(t, &fakePushRepo{logOpts: "tip ^base"}, config.DefaultConfig(),
		func(o string) ([]byte, error) { got = o; return []byte("[]"), nil }, pushLine)
	assert.Equal(t, 0, code)
	assert.Empty(t, out)
	assert.Equal(t, "tip ^base", got)
}

func TestPrePush_SecretBlocksWithoutPrintingItsValue(t *testing.T) {
	code, out := prePushRun(t, &fakePushRepo{logOpts: "tip"}, config.DefaultConfig(),
		func(string) ([]byte, error) { return []byte(oneLeak), nil }, pushLine)

	assert.Equal(t, 1, code)
	assert.Contains(t, out, "PipelineGuard detuvo este push: hay 1 clave(s) nueva(s)")
	assert.Contains(t, out, "Token de GitHub")
	assert.Contains(t, out, "settings.py:1")
	assert.Contains(t, out, "git commit --amend")
	assert.Contains(t, out, "pipelineguard check")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(out), "git push --no-verify"))
}

func TestPrePush_FailThresholdDoesNotMatter(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.FailThreshold = "MEDIUM"
	cfg.Enforce = false
	code, _ := prePushRun(t, &fakePushRepo{logOpts: "tip"}, cfg,
		func(string) ([]byte, error) { return []byte(oneLeak), nil }, pushLine)
	assert.Equal(t, 1, code)
}

func TestPrePush_IgnorePathsLetsItThroughAndSaysSo(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.IgnorePaths = []string{"settings.py"}
	code, out := prePushRun(t, &fakePushRepo{logOpts: "tip"}, cfg,
		func(string) ([]byte, error) { return []byte(oneLeak), nil }, pushLine)
	assert.Equal(t, 0, code)
	assert.Contains(t, out, "se ignoraron 1 hallazgo(s) por ignore_paths")
	assert.NotContains(t, out, "detuvo")
}

func TestPrePush_GitleaksDisabledSaysSo(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Scanners.Gitleaks = false
	code, out := prePushRun(t, &fakePushRepo{logOpts: "tip"}, cfg, neverScan(t), pushLine)
	assert.Equal(t, 0, code)
	assert.Contains(t, out, "no se revisaron claves")
}

func TestPrePush_ToolFailuresStopThePush(t *testing.T) {
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		repo  *fakePushRepo
		scan  func(string) ([]byte, error)
		stdin string
	}{
		"bad stdin":       {&fakePushRepo{}, nil, "garbage\n"},
		"range error":     {&fakePushRepo{err: boom}, nil, pushLine},
		"gitleaks error":  {&fakePushRepo{logOpts: "tip"}, func(string) ([]byte, error) { return nil, boom }, pushLine},
		"unparsable JSON": {&fakePushRepo{logOpts: "tip"}, func(string) ([]byte, error) { return []byte("no"), nil }, pushLine},
	} {
		t.Run(name, func(t *testing.T) {
			scan := c.scan
			if scan == nil {
				scan = neverScan(t)
			}
			code, out := prePushRun(t, c.repo, config.DefaultConfig(), scan, c.stdin)
			assert.Equal(t, 2, code)
			assert.Contains(t, out, "no se revisó nada")
			assert.Contains(t, out, "git push --no-verify")
		})
	}
}

func TestPrePush_ConfigErrorStopsThePush(t *testing.T) {
	var stderr bytes.Buffer
	deps := prePushDeps{
		repo:       &fakePushRepo{},
		loadConfig: func(string) (config.Config, error) { return config.Config{}, errors.New("bad yaml") },
		gitleaks:   neverScan(t),
		chdir:      func(string) error { return nil },
	}
	assert.Equal(t, 2, runPrePush("origin", strings.NewReader(pushLine), deps, &stderr))
	assert.Contains(t, stderr.String(), "bad yaml")
}

func TestPrePush_ManyPlacesAreTruncated(t *testing.T) {
	many := `[{"RuleID":"r","File":"a","StartLine":1},{"RuleID":"r","File":"a","StartLine":2},{"RuleID":"r","File":"a","StartLine":3},{"RuleID":"r","File":"a","StartLine":4}]`
	_, out := prePushRun(t, &fakePushRepo{logOpts: "tip"}, config.DefaultConfig(),
		func(string) ([]byte, error) { return []byte(many), nil }, pushLine)
	assert.Contains(t, out, "… y 1 lugar(es) más")
}

func TestPrePushCmdIsHidden(t *testing.T) {
	assert.True(t, newPrePushCmd().Hidden)
}

func TestPrePush_GitleaksConfigWithoutRulesStopsThePush(t *testing.T) {
	var stderr bytes.Buffer
	deps := prePushDeps{
		repo:           &fakePushRepo{logOpts: "tip ^base"},
		loadConfig:     func(string) (config.Config, error) { return config.DefaultConfig(), nil },
		gitleaks:       neverScan(t),
		chdir:          func(string) error { return nil },
		gitleaksConfig: func() error { return scanners.ErrGitleaksConfigWithoutRules },
	}

	code := runPrePush("origin", strings.NewReader(pushLine), deps, &stderr)

	assert.Equal(t, 2, code, "a tool failure, never 'nothing found'")
	assert.Contains(t, stderr.String(), "no se revisó nada")
	assert.Contains(t, stderr.String(), "useDefault = true")
	assert.Contains(t, stderr.String(), "--no-verify")
}

func TestPrePush_GitleaksConfigIsNotCheckedWithoutNewCommits(t *testing.T) {
	var stderr bytes.Buffer
	deps := prePushDeps{
		repo:           &fakePushRepo{empty: true},
		loadConfig:     func(string) (config.Config, error) { return config.DefaultConfig(), nil },
		gitleaks:       neverScan(t),
		chdir:          func(string) error { return nil },
		gitleaksConfig: func() error { t.Fatal("nothing to scan"); return nil },
	}
	assert.Equal(t, 0, runPrePush("origin", strings.NewReader(pushLine), deps, &stderr))
}
