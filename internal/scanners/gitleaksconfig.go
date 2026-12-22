package scanners

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// gitleaksConfigName is the file gitleaks reads from the folder it scans.
const gitleaksConfigName = ".gitleaks.toml"

// maxGitleaksConfigSize bounds how much of the file is read.
const maxGitleaksConfigSize = 1 << 20

// ErrGitleaksConfigWithoutRules is returned by GitleaksConfigProblem.
var ErrGitleaksConfigWithoutRules = errors.New(".gitleaks.toml no define reglas (ni `[[rules]]` ni `[extend]` con `useDefault = true`), " +
	"así que gitleaks no busca nada y siempre diría que no hay claves. " +
	"Si solo querías una lista de excepciones, agrega `[extend]` y debajo `useDefault = true`")

// GitleaksConfigProblem reports a .gitleaks.toml in dir that leaves gitleaks
// without a single rule, which makes it find nothing without saying so. That is
// the usual result of writing only an allowlist. It returns nil when the file
// is fine, does not exist or cannot be read (gitleaks will say what is wrong
// with it), and when GITLEAKS_CONFIG or GITLEAKS_CONFIG_TOML is set, because
// gitleaks then does not read the file.
//
// There is no TOML parser here on purpose: it is a small text check that
// ignores comments and prefers to accept a file it does not understand over
// warning about a good one.
func GitleaksConfigProblem(dir string) error {
	if os.Getenv("GITLEAKS_CONFIG") != "" || os.Getenv("GITLEAKS_CONFIG_TOML") != "" {
		return nil
	}
	f, err := os.Open(filepath.Join(dir, gitleaksConfigName))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxGitleaksConfigSize+1))
	if err != nil || len(data) > maxGitleaksConfigSize {
		return nil
	}
	if gitleaksConfigHasRules(string(data)) {
		return nil
	}
	return ErrGitleaksConfigWithoutRules
}

var (
	// tableHeader matches `[name]` and `[[name]]`.
	tableHeader = regexp.MustCompile(`^\[\[?\s*([^\[\]]*?)\s*\]\]?$`)
	// inlineExtend finds the keys that make an inline `extend = {...}` useful.
	inlineExtend = regexp.MustCompile(`(?i)\b(usedefault\s*=\s*true|path\s*=|url\s*=)`)
)

// gitleaksConfigHasRules reports whether the TOML text defines rules directly or
// extends a configuration that has them. Keys are compared without regard to
// case, as gitleaks does.
func gitleaksConfigHasRules(text string) bool {
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripTOMLComment(raw))
		if line == "" {
			continue
		}
		if m := tableHeader.FindStringSubmatch(line); m != nil {
			section = strings.ToLower(strings.ReplaceAll(m[1], " ", ""))
			if section == "rules" {
				return true
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		full := strings.ToLower(strings.ReplaceAll(strings.Trim(key, " \t"), " ", ""))
		if section != "" {
			full = section + "." + full
		}
		value = strings.TrimSpace(value)
		switch {
		case full == "rules" || strings.HasPrefix(full, "rules."):
			return true
		case full == "extend.usedefault" && strings.HasPrefix(value, "true"):
			return true
		case (full == "extend.path" || full == "extend.url") && value != "" && value != `""`:
			return true
		case full == "extend" && inlineExtend.MatchString(value):
			return true
		}
	}
	return false
}

// stripTOMLComment removes a trailing `# comment`, leaving a # inside a quoted
// string alone.
func stripTOMLComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return line[:i]
		}
	}
	return line
}
