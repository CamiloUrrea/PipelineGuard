package check

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/ignore"
)

// areaBrowser is the area that looks for private keys in browser-visible
// variables.
const areaBrowser = "Claves privadas en variables públicas del navegador"

// maxBrowserFileSize is the biggest file that is read. Source and .env files are
// small; anything bigger is generated or data.
const maxBrowserFileSize = 1 << 20

// Errors a file reader returns for a file that is deliberately not read.
var (
	// ErrTooLarge means the file is over maxBrowserFileSize: it is reported as a
	// known limit of the review.
	ErrTooLarge = errors.New("el archivo pesa más de 1 MiB")
	// ErrNotRegular means the path is a symlink, a folder or a device. It is
	// skipped without a word: symlinks are never followed.
	ErrNotRegular = errors.New("no es un archivo normal")
)

// ReadProjectFile reads a file of the project for the browser check. It never
// follows symlinks and refuses files over 1 MiB. A file that does not exist
// returns an error satisfying errors.Is(err, os.ErrNotExist).
func ReadProjectFile(name string) ([]byte, error) {
	before, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if before.Size() > maxBrowserFileSize {
		return nil, ErrTooLarge
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// The path may have been swapped for a symlink between Lstat and Open.
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, ErrNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBrowserFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBrowserFileSize {
		return nil, ErrTooLarge
	}
	return data, nil
}

var (
	codeExtensions = []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro"}
	htmlLike       = []string{".vue", ".svelte", ".astro"}
	skippedDirs    = []string{"node_modules", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit", "vendor", "__tests__"}

	// publicPrefixes are the prefixes that make a framework copy a variable into
	// the code sent to the visitor.
	publicPrefixes = []string{
		"NEXT_PUBLIC_", "VITE_", "EXPO_PUBLIC_", "REACT_APP_", "GATSBY_", "NUXT_PUBLIC_", "VUE_APP_", "PUBLIC_",
	}

	// safeSegments mark a name that is public on purpose.
	safeSegments = []string{"ANON", "PUBLISHABLE", "PUBLIC", "SITE"}

	// privateSuffixes are names that are secret whatever the service is (rules 1
	// and 2), as lists of whole segments.
	privateSuffixes = [][]string{
		{"SECRET"}, {"SECRET", "KEY"}, {"SECRET", "TOKEN"}, {"SECRET", "ACCESS", "KEY"}, {"PRIVATE", "KEY"},
		{"SERVICE", "ROLE"}, {"SERVICE", "ROLE", "KEY"}, {"SERVICE", "KEY"}, {"PASSWORD"}, {"ADMIN", "KEY"}, {"AUTH", "TOKEN"},
		{"DATABASE", "URL"}, {"POSTGRES", "URL"}, {"MONGODB", "URI"}, {"MONGO", "URI"}, {"REDIS", "URL"},
	}

	// serverProviders only offer keys meant for servers (rule 3).
	serverProviders = []string{
		"OPENAI", "ANTHROPIC", "CLAUDE", "GEMINI", "OPENROUTER", "GROQ", "MISTRAL", "DEEPSEEK",
		"COHERE", "REPLICATE", "HUGGINGFACE", "ELEVENLABS", "PERPLEXITY", "RESEND", "SENDGRID",
	}
)

// publicPrefix returns the prefix of name that exposes it, if any.
func publicPrefix(name string) (string, bool) {
	for _, p := range publicPrefixes {
		if strings.HasPrefix(name, p) {
			return p, true
		}
	}
	return "", false
}

// isPrivateName reports whether name is exposed to the browser by its prefix and
// is, by its name alone, a secret. It is deliberately narrow: a miss is better
// than a false alarm.
func isPrivateName(name string) bool {
	prefix, ok := publicPrefix(name)
	if !ok {
		return false
	}
	segments := strings.FieldsFunc(strings.ToUpper(strings.TrimPrefix(name, prefix)), func(r rune) bool { return r == '_' })
	if len(segments) == 0 || slices.ContainsFunc(segments, func(s string) bool { return slices.Contains(safeSegments, s) }) {
		return false
	}
	for _, suffix := range privateSuffixes {
		if slices.Equal(segments[max(0, len(segments)-len(suffix)):], suffix) {
			return true
		}
	}
	last := segments[len(segments)-1]
	return (last == "KEY" || last == "TOKEN") && slices.ContainsFunc(segments, func(s string) bool { return slices.Contains(serverProviders, s) })
}

type fileKind int

const (
	notEligible fileKind = iota
	codeFile
	envFile
)

// kindOf decides whether the browser check reads a file, and how.
func kindOf(file string) fileKind {
	dir, base := path.Split(strings.ToLower(file))
	for seg := range strings.SplitSeq(dir, "/") {
		if slices.Contains(skippedDirs, seg) {
			return notEligible
		}
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return envFile
	}
	if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.HasSuffix(base, ".min.js") {
		return notEligible
	}
	if slices.Contains(codeExtensions, path.Ext(base)) {
		return codeFile
	}
	return notEligible
}

// hit is a variable name found in a file. It never holds a value.
type hit struct {
	name string
	line int
}

var (
	reEnvName     = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	reDotRead     = regexp.MustCompile(`(?:^|[^\w$.])(process\.env|import\.meta\.env)(?:\?\.|\.)([A-Za-z_][A-Za-z0-9_]*)`)
	reBracketRead = regexp.MustCompile("(?:^|[^\\w$.])(process\\.env|import\\.meta\\.env)(?:\\?\\.)?\\[\\s*[\"'`]([A-Za-z_][A-Za-z0-9_]*)[\"'`]\\s*\\]")
	reDestructure = regexp.MustCompile(`(?:^|[^\w$])(const|let|var)\s*\{([^{}]*)\}\s*=\s*(?:process\.env|import\.meta\.env)(?:[^\w$.\[]|$)`)
	reSvelteImp   = regexp.MustCompile(`(?:^|[^\w$])(import)\s*(?:type\s*)?\{([^{}]*)\}\s*from\s*["']\$env/(?:static|dynamic)/public["']`)
	reSvelteDot   = regexp.MustCompile(`(?:^|[^\w$.])(env)(?:\?\.|\.)([A-Za-z_][A-Za-z0-9_]*)`)
	reSvelteBrack = regexp.MustCompile("(?:^|[^\\w$.])(env)(?:\\?\\.)?\\[\\s*[\"'`]([A-Za-z_][A-Za-z0-9_]*)[\"'`]\\s*\\]")
	reLeadingName = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)`)
)

// envHits lists the names defined in an env file. Only the name is extracted;
// the rest of each line is never kept.
func envHits(data []byte) []hit {
	var hits []hit
	line := 0
	for l := range strings.SplitSeq(string(data), "\n") {
		line++
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		if m := reEnvName.FindStringSubmatch(l); m != nil {
			hits = append(hits, hit{name: m[1], line: line})
		}
	}
	return hits
}

// lexed is source code with comments blanked out (same offsets) and a map of
// the bytes that sit inside a string literal.
type lexed struct {
	code  []byte
	inStr []bool
}

// lex blanks comments and marks string contents. It is a small approximation of
// JavaScript: a regex literal holding a quote can confuse it, but a string
// ends at the end of its line, so the damage stays local, and it errs towards
// seeing less.
func lex(text string, html bool) lexed {
	code := []byte(text)
	inStr := make([]bool, len(code))
	blank := func(from, to int) {
		for k := from; k < to; k++ {
			if code[k] != '\n' {
				code[k] = ' '
			}
		}
	}
	var templates []int // brace depth at which each open `${` started
	depth := 0
	for i := 0; i < len(code); {
		c := code[i]
		switch {
		case c == '/' && i+1 < len(code) && code[i+1] == '/':
			end := i
			for end < len(code) && code[end] != '\n' {
				end++
			}
			blank(i, end)
			i = end
		case c == '/' && i+1 < len(code) && code[i+1] == '*':
			end := len(code)
			if k := strings.Index(text[i+2:], "*/"); k >= 0 {
				end = i + 2 + k + 2
			}
			blank(i, end)
			i = end
		case html && strings.HasPrefix(text[i:], "<!--"):
			end := len(code)
			if k := strings.Index(text[i+4:], "-->"); k >= 0 {
				end = i + 4 + k + 3
			}
			blank(i, end)
			i = end
		case c == '\'' || c == '"':
			end := i + 1
			for end < len(code) && code[end] != c && code[end] != '\n' {
				if code[end] == '\\' {
					end++
				}
				end++
			}
			end = min(end+1, len(code))
			markString(inStr, i, end)
			i = end
		case c == '`':
			i = lexTemplate(code, inStr, i+1, &templates, &depth, i)
		case c == '{':
			depth++
			i++
		case c == '}':
			if n := len(templates); n > 0 && templates[n-1] == depth {
				templates = templates[:n-1]
				i = lexTemplate(code, inStr, i+1, &templates, &depth, i)
			} else {
				depth--
				i++
			}
		default:
			i++
		}
	}
	return lexed{code: code, inStr: inStr}
}

func markString(inStr []bool, from, to int) {
	for k := from; k < min(to, len(inStr)); k++ {
		inStr[k] = true
	}
}

// lexTemplate walks the text of a template literal from i until its closing
// backtick or a `${`, which goes back to code. start is where the string began.
func lexTemplate(code []byte, inStr []bool, i int, templates *[]int, depth *int, start int) int {
	markString(inStr, start, i)
	for i < len(code) {
		switch {
		case code[i] == '\\':
			markString(inStr, i, i+2)
			i += 2
		case code[i] == '`':
			inStr[i] = true
			return i + 1
		case code[i] == '$' && i+1 < len(code) && code[i+1] == '{':
			markString(inStr, i, i+2)
			*depth++
			*templates = append(*templates, *depth)
			return i + 2
		default:
			inStr[i] = true
			i++
		}
	}
	return i
}

// codeHits lists the names that the code really reads from the environment.
func codeHits(file string, data []byte) []hit {
	text := string(data)
	lx := lex(text, slices.Contains(htmlLike, path.Ext(strings.ToLower(file))))
	code := string(lx.code)

	var newlines []int
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			newlines = append(newlines, i)
		}
	}
	lineOf := func(offset int) int { return sort.SearchInts(newlines, offset) + 1 }
	lines := strings.Split(text, "\n")

	var hits []hit
	add := func(name string, offset int) {
		line := lineOf(offset)
		if skippedLine(lines[line-1]) {
			return
		}
		hits = append(hits, hit{name: name, line: line})
	}
	// each runs re over the code and calls found for every match that starts
	// outside a string literal.
	each := func(re *regexp.Regexp, found func(m []int)) {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if head := m[2]; head >= 0 && !lx.inStr[head] {
				found(m)
			}
		}
	}

	for _, re := range []*regexp.Regexp{reDotRead, reBracketRead} {
		each(re, func(m []int) { add(code[m[4]:m[5]], m[4]) })
	}
	// listed adds the names in the body of a `{ A, B: alias }` list, which sits
	// at code[from:to].
	listed := func(from, to int) {
		offset := from
		for entry := range strings.SplitSeq(code[from:to], ",") {
			if m := reLeadingName.FindStringSubmatchIndex(entry); m != nil && !strings.HasPrefix(strings.TrimSpace(entry), "...") {
				add(entry[m[2]:m[3]], offset+m[2])
			}
			offset += len(entry) + 1
		}
	}
	// const { A, B: alias } = import.meta.env
	each(reDestructure, func(m []int) { listed(m[4], m[5]) })
	if strings.Contains(code, "$env/static/public") || strings.Contains(code, "$env/dynamic/public") {
		each(reSvelteImp, func(m []int) { listed(m[4], m[5]) })
		for _, re := range []*regexp.Regexp{reSvelteDot, reSvelteBrack} {
			each(re, func(m []int) { add(code[m[4]:m[5]], m[4]) })
		}
	}
	return hits
}

// skippedLine reports whether a line looks like a comment.
func skippedLine(line string) bool {
	t := strings.TrimSpace(line)
	for _, p := range []string{"//", "*", "/*", "<!--", "#"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

type place struct {
	file string
	line int
}

func (p place) String() string { return fmt.Sprintf("%s:%d", oneLine(p.file), p.line) }

type exposure struct{ code, env []place }

// browserResult is the outcome of the browser area.
type browserResult struct {
	items []Item
	// hidden is how many files ignore_paths kept out that would have produced a
	// finding.
	hidden int
	// accepted is how many findings (a name in a file) an acceptance hid.
	accepted int
	// examined is how many eligible files were read and were not ignored.
	examined int
	gaps     []Gap
}

// browserSecrets reads the eligible files and builds one item per exposed name.
func browserSecrets(files []string, ignored ignore.Matcher, read func(string) ([]byte, error)) browserResult {
	return browserSecretsAccepting(files, ignored, nil, read)
}

// browserSecretsAccepting is browserSecrets for a project with accepted
// findings. The finding is a name in one file: accepting it leaves the same name
// in another file reported.
func browserSecretsAccepting(files []string, ignored ignore.Matcher, acc *accept.Set, read func(string) ([]byte, error)) browserResult {
	var res browserResult
	eligible := slices.Clone(files)
	slices.Sort(eligible)
	eligible = slices.Compact(eligible)
	eligible = slices.DeleteFunc(eligible, func(f string) bool { return kindOf(f) == notEligible })
	if len(eligible) == 0 {
		return res
	}
	if read == nil {
		res.gaps = append(res.gaps, Gap{What: areaBrowser, Why: "no hay forma de leer los archivos del proyecto", Failed: true})
		return res
	}

	found := make(map[string]*exposure)
	// decided remembers the verdict on each key, so a name read on several lines
	// of one file is one finding.
	decided := make(map[string]bool)
	var tooLarge, failed []string
	for _, f := range eligible {
		skip := ignored.Match(f)
		data, err := read(f)
		switch {
		case err == nil:
		case errors.Is(err, os.ErrNotExist), errors.Is(err, ErrNotRegular), skip:
			continue
		case errors.Is(err, ErrTooLarge):
			tooLarge = append(tooLarge, oneLine(f))
			continue
		default:
			failed = append(failed, fmt.Sprintf("%s (%s)", oneLine(f), oneLine(err.Error())))
			continue
		}

		var hits []hit
		if kindOf(f) == envFile {
			hits = envHits(data)
		} else {
			hits = codeHits(f, data)
		}
		exposed := false
		for _, h := range hits {
			if !isPrivateName(h.name) {
				continue
			}
			exposed = true
			if skip {
				continue
			}
			key := accept.BrowserKey(h.name, f)
			hide, seen := decided[key]
			if !seen {
				hide = acc.Hide(key)
				decided[key] = hide
				if hide {
					res.accepted++
				}
			}
			if hide {
				continue
			}
			e := found[h.name]
			if e == nil {
				e = new(exposure)
				found[h.name] = e
			}
			if kindOf(f) == envFile {
				e.env = append(e.env, place{f, h.line})
			} else {
				e.code = append(e.code, place{f, h.line})
			}
		}
		switch {
		case skip && exposed:
			res.hidden++
		case !skip:
			res.examined++
		}
	}

	if len(tooLarge) > 0 {
		res.gaps = append(res.gaps, Gap{What: areaBrowser, Why: "no revisé " + strings.Join(limit(tooLarge, 3), ", ") + ": pesa más de 1 MiB"})
	}
	if len(failed) > 0 {
		res.gaps = append(res.gaps, Gap{What: areaBrowser, Why: "no pude leer " + strings.Join(limit(failed, 3), ", "), Failed: true})
	}

	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		res.items = append(res.items, browserItem(name, found[name]))
	}
	return res
}

func browserItem(name string, e *exposure) Item {
	prefix, _ := publicPrefix(name)
	byPlace := func(a, b place) int { return cmp.Or(strings.Compare(a.file, b.file), a.line-b.line) }
	var where, keys []string
	for _, group := range [][]place{e.code, e.env} {
		sorted := slices.Compact(slices.SortedFunc(slices.Values(group), byPlace))
		for _, p := range sorted {
			where = append(where, p.String())
			keys = append(keys, accept.BrowserKey(name, p.file))
		}
	}

	reach, host := "el navegador", "el código que descarga cualquier visitante"
	server := "una ruta de API, una función de servidor o un backend"
	if prefix == "EXPO_PUBLIC_" {
		reach, host = "la app", "el código de la app que instalan tus usuarios"
		server = "un backend propio"
	}
	safe := oneLine(strings.TrimPrefix(name, prefix))
	title := "Clave privada visible en " + reach + ": " + oneLine(name)
	return Item{
		Severity: "CRITICAL",
		Title:    title,
		Where:    where,
		Keys:     uniqueSorted(keys),
		Why: fmt.Sprintf("El prefijo `%s` hace que el framework copie el valor de esta variable en %s, aunque `.env` esté en `.gitignore`. "+
			"Se detecta por el nombre: PipelineGuard no leyó el valor, así que puede que no sea realmente secreta.", prefix, host),
		Fix: []string{
			"Si ya publicaste o compartiste la app con una clave real en esta variable, revócala en el servicio que la emitió y crea una nueva. Hazlo primero: quitarla del código no borra lo que ya descargaron.",
			fmt.Sprintf("Cámbiale el nombre a `%s`, sin el prefijo, y léela solo en el servidor: %s. %s debe llamar a eso, no al servicio con la clave.", safe, server, capitalize(reach)),
			"Renombrarla sola rompe el código que la usa en " + reach + ": mueve también esa llamada al servidor.",
			"Si esta variable en realidad no es secreta, acepta el aviso con `pipelineguard accept " + idPlaceholder + " --reason \"...\"` o dale un nombre que no parezca privado.",
		},
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
