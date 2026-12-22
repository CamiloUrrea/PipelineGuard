// Package config loads PipelineGuard's optional .pipelineguard.yml file into a
// typed Config, falling back to built-in defaults for every field the file
// leaves unset. It only understands YAML: there is no generic multi-format
// loader here on purpose.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"pipelineguard/internal/ignore"
	"pipelineguard/internal/scoring"
)

// ScannersConfig toggles which security scanners PipelineGuard runs.
type ScannersConfig struct {
	Gitleaks bool `yaml:"gitleaks"`
	Trivy    bool `yaml:"trivy"`
	Semgrep  bool `yaml:"semgrep"`
}

// Config is the parsed representation of .pipelineguard.yml. See docs/config.md
// for the field-by-field schema.
type Config struct {
	Scanners        ScannersConfig `yaml:"scanners"`
	Enforce         bool           `yaml:"enforce"`
	FailThreshold   string         `yaml:"fail_threshold"`
	FailOn          string         `yaml:"fail_on"`
	IgnorePaths     []string       `yaml:"ignore_paths"`
	SeverityWeights map[string]int `yaml:"severity_weights"`
}

// validFailThresholds is the set of accepted fail_threshold values
// (case-sensitive).
var validFailThresholds = map[string]struct{}{
	"CRITICAL": {},
	"HIGH":     {},
	"MEDIUM":   {},
}

// Values of Config.FailOn.
const (
	// FailOnAll counts every finding towards fail_threshold.
	FailOnAll = "all"
	// FailOnNew leaves out the secrets that were already in the history before
	// the pull request.
	FailOnNew = "new"
)

// DefaultConfig returns the configuration used when .pipelineguard.yml is absent
// (and, field by field, whenever the file omits a value).
//
// SeverityWeights is a fresh copy of scoring.DefaultSeverityWeights so callers
// — and the YAML merge in Load — never mutate the shared package-level map.
func DefaultConfig() Config {
	weights := make(map[string]int, len(scoring.DefaultSeverityWeights))
	for sev, w := range scoring.DefaultSeverityWeights {
		weights[sev] = w
	}

	return Config{
		Scanners: ScannersConfig{
			Gitleaks: true,
			Trivy:    true,
			Semgrep:  false,
		},
		Enforce:         false,
		FailThreshold:   "CRITICAL",
		FailOn:          FailOnAll,
		IgnorePaths:     nil,
		SeverityWeights: weights,
	}
}

// Load reads the YAML config file at path.
//
// The file is optional: if it does not exist, Load returns DefaultConfig() and
// no error. When it does exist, parsing starts from DefaultConfig() and
// yaml.Unmarshal merges the file on top, so any field the file omits keeps its
// default value — including individual keys of the scanners block and of
// severity_weights (yaml.v3 decodes into the existing struct/map without
// clearing untouched entries; this is covered by config_test.go).
//
// FailThreshold must be one of "CRITICAL", "HIGH", "MEDIUM" and FailOn one of
// "all", "new" (both case-sensitive); anything else is a descriptive error.
// Every ignore_paths pattern must be accepted by internal/ignore, otherwise the
// error names the pattern. Malformed YAML is returned as an error wrapped with
// %w, never a panic.
func Load(path string) (Config, error) {
	cfg := DefaultConfig()

	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return Config{}, fmt.Errorf("reading config file %q: %w", path, err)
	}

	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parsing config file %q: %w", path, err)
	}

	if _, ok := validFailThresholds[cfg.FailThreshold]; !ok {
		return Config{}, fmt.Errorf(
			"invalid fail_threshold %q: must be one of CRITICAL, HIGH, MEDIUM", cfg.FailThreshold)
	}

	if cfg.FailOn != FailOnAll && cfg.FailOn != FailOnNew {
		return Config{}, fmt.Errorf("invalid fail_on %q: must be one of all, new", cfg.FailOn)
	}

	if _, err := ignore.New(cfg.IgnorePaths); err != nil {
		return Config{}, fmt.Errorf("invalid ignore_paths: %w", err)
	}

	return cfg, nil
}

// Warnings lists, in Spanish, the keys of the file at path that Load ignores:
// usually typos such as fail_treshold, which would otherwise leave people
// believing a setting is active. Each one says its line and, when it is close to
// a known key, which one was probably meant. It never reports a value, and
// severity_weights keys are free. A missing or unreadable file, or one that is
// not valid YAML, has no warnings: Load reports those as errors.
func Warnings(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	name := filepath.Base(path)
	type warning struct {
		line int
		msg  string
	}
	var found []warning
	check := func(mapping *yaml.Node, known []string, prefix string) {
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			key := mapping.Content[i]
			// Merge keys and aliases are resolved by yaml itself: not judged.
			if key.Kind != yaml.ScalarNode || key.Tag == "!!merge" {
				continue
			}
			if slices.Contains(known, key.Value) {
				continue
			}
			shown := prefix + sanitizeKey(key.Value)
			msg := fmt.Sprintf("%s, línea %d: `%s` no es una opción conocida y se ignora.", name, key.Line, shown)
			if near := closest(key.Value, known); near != "" {
				msg += fmt.Sprintf(" ¿Quisiste decir `%s%s`?", prefix, near)
			}
			found = append(found, warning{key.Line, msg})
		}
	}

	top := doc.Content[0]
	if top.Kind != yaml.MappingNode {
		return nil
	}
	check(top, yamlKeys(reflect.TypeOf(Config{})), "")
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "scanners" && top.Content[i+1].Kind == yaml.MappingNode {
			check(top.Content[i+1], yamlKeys(reflect.TypeOf(ScannersConfig{})), "scanners.")
		}
	}
	// In file order, whatever block they came from.
	slices.SortStableFunc(found, func(a, b warning) int { return a.line - b.line })
	var out []string
	for _, w := range found {
		out = append(out, w.msg)
	}
	return out
}

// yamlKeys returns the yaml names of the fields of a struct type, so the list of
// known keys can never fall behind the struct.
func yamlKeys(t reflect.Type) []string {
	var keys []string
	for i := range t.NumField() {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); name != "" && name != "-" {
			keys = append(keys, name)
		}
	}
	return keys
}

// sanitizeKey makes a key from the file safe to print: no control characters.
func sanitizeKey(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

// closest returns the known key that is at most two edits away from key, the
// nearest one, or "" when none is close enough to be a likely typo.
func closest(key string, known []string) string {
	best, bestDist := "", 3
	for _, k := range known {
		if d := editDistance(key, k); d < bestDist && d <= len([]rune(key))/2 {
			best, bestDist = k, d
		}
	}
	return best
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}
