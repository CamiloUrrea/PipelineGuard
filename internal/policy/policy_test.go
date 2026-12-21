package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"pipelineguard/internal/config"
	"pipelineguard/internal/parsers"
)

func finding(sev string) parsers.Finding {
	return parsers.Finding{Tool: "trivy", Severity: sev, File: "go.sum", Rule: "CVE-X", Message: "m"}
}

func cfg(enforce bool, threshold string) config.Config {
	c := config.DefaultConfig()
	c.Enforce = enforce
	c.FailThreshold = threshold
	return c
}

func TestShouldFail_InformationalModeNeverFails(t *testing.T) {
	findings := []parsers.Finding{finding("CRITICAL"), finding("CRITICAL")}

	fail, reason := ShouldFail(findings, cfg(false, "CRITICAL"))

	assert.False(t, fail)
	assert.NotEmpty(t, reason)
}

func TestShouldFail_EnforceCriticalWithCritical(t *testing.T) {
	findings := []parsers.Finding{finding("LOW"), finding("CRITICAL")}

	fail, reason := ShouldFail(findings, cfg(true, "CRITICAL"))

	assert.True(t, fail)
	assert.NotEmpty(t, reason)
}

func TestShouldFail_EnforceCriticalWithoutCritical(t *testing.T) {
	findings := []parsers.Finding{finding("HIGH"), finding("MEDIUM"), finding("LOW")}

	fail, reason := ShouldFail(findings, cfg(true, "CRITICAL"))

	assert.False(t, fail)
	assert.NotEmpty(t, reason)
}

func TestShouldFail_EnforceMediumWithHigherSeverity(t *testing.T) {
	// HIGH (rank 3) is above the MEDIUM (rank 2) threshold.
	findings := []parsers.Finding{finding("HIGH")}

	fail, reason := ShouldFail(findings, cfg(true, "MEDIUM"))

	assert.True(t, fail)
	assert.NotEmpty(t, reason)
}

func TestShouldFail_EnforceMediumExactMatch(t *testing.T) {
	// The threshold itself must count: rank >= threshold.
	findings := []parsers.Finding{finding("MEDIUM")}

	fail, reason := ShouldFail(findings, cfg(true, "MEDIUM"))

	assert.True(t, fail)
	assert.NotEmpty(t, reason)
}

func TestShouldFail_EnforceEmptyFindings(t *testing.T) {
	fail, reason := ShouldFail(nil, cfg(true, "CRITICAL"))

	assert.False(t, fail)
	assert.NotEmpty(t, reason)
}

func TestShouldFail_ReasonAlwaysNonEmpty(t *testing.T) {
	cases := []struct {
		name     string
		findings []parsers.Finding
		cfg      config.Config
	}{
		{"informational", []parsers.Finding{finding("CRITICAL")}, cfg(false, "CRITICAL")},
		{"enforce fail", []parsers.Finding{finding("CRITICAL")}, cfg(true, "HIGH")},
		{"enforce pass", []parsers.Finding{finding("LOW")}, cfg(true, "HIGH")},
		{"enforce empty", nil, cfg(true, "MEDIUM")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, reason := ShouldFail(tc.findings, tc.cfg)
			assert.NotEmpty(t, reason)
		})
	}
}

func old(f parsers.Finding) parsers.Finding {
	f.Preexisting = true
	return f
}

func cfgFailOnNew(threshold string) config.Config {
	c := cfg(true, threshold)
	c.FailOn = config.FailOnNew
	return c
}

func TestShouldFail_FailOnNew(t *testing.T) {
	tests := []struct {
		name         string
		findings     []parsers.Finding
		cfg          config.Config
		wantFail     bool
		wantInReason string
	}{
		{"default counts old findings", []parsers.Finding{old(finding("CRITICAL"))}, cfg(true, "CRITICAL"), true, ""},
		{"all counts old findings", []parsers.Finding{old(finding("CRITICAL"))}, func() config.Config {
			c := cfg(true, "CRITICAL")
			c.FailOn = config.FailOnAll
			return c
		}(), true, ""},
		{"new skips old findings and says how many", []parsers.Finding{old(finding("CRITICAL")), old(finding("HIGH"))}, cfgFailOnNew("HIGH"), false, "2 clave(s)"},
		{"new still fails on a new finding", []parsers.Finding{old(finding("CRITICAL")), finding("CRITICAL")}, cfgFailOnNew("CRITICAL"), true, "1 clave(s)"},
		{"new says nothing when nothing was skipped", []parsers.Finding{finding("CRITICAL")}, cfgFailOnNew("CRITICAL"), true, ""},
		{"old findings under the threshold are not mentioned", []parsers.Finding{old(finding("LOW"))}, cfgFailOnNew("CRITICAL"), false, ""},
		{"informational mode never fails", []parsers.Finding{finding("CRITICAL")}, func() config.Config {
			c := cfgFailOnNew("CRITICAL")
			c.Enforce = false
			return c
		}(), false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fail, reason := ShouldFail(tt.findings, tt.cfg)
			assert.Equal(t, tt.wantFail, fail, reason)
			if tt.wantInReason != "" {
				assert.Contains(t, reason, tt.wantInReason)
			} else {
				assert.NotContains(t, reason, "fail_on")
			}
		})
	}
}
