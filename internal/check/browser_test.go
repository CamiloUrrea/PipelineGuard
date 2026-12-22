package check

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pipelineguard/internal/config"
	"pipelineguard/internal/ignore"
)

func TestIsPrivateName(t *testing.T) {
	private := []string{
		"NEXT_PUBLIC_OPENAI_API_KEY", "VITE_ANTHROPIC_API_KEY", "EXPO_PUBLIC_GEMINI_KEY", "REACT_APP_GROQ_TOKEN",
		"GATSBY_RESEND_API_KEY", "NUXT_PUBLIC_SENDGRID_API_KEY", "VUE_APP_OPENROUTER_KEY", "PUBLIC_ELEVENLABS_API_KEY",
		"NEXT_PUBLIC_STRIPE_SECRET_KEY", "VITE_JWT_SECRET", "NEXT_PUBLIC_SECRET", "VITE_AWS_SECRET_ACCESS_KEY",
		"VITE_CLIENT_SECRET_TOKEN", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE",
		"VITE_SERVICE_KEY", "VITE_PRIVATE_KEY", "VITE_DB_PASSWORD", "VITE_ADMIN_KEY", "VITE_AUTH_TOKEN",
		"NEXT_PUBLIC_DATABASE_URL", "VITE_POSTGRES_URL", "VITE_MONGODB_URI", "VITE_MONGO_URI", "VITE_REDIS_URL",
		"VITE_PROD_DATABASE_URL", "VITE_OPENAI_ORG_TOKEN", "NEXT_PUBLIC_CLAUDE_API_KEY",
	}
	for _, name := range private {
		assert.True(t, isPrivateName(name), name)
	}
	silent := []string{
		"NEXT_PUBLIC_SUPABASE_ANON_KEY", "VITE_FIREBASE_API_KEY", "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY",
		"NEXT_PUBLIC_RECAPTCHA_SITE_KEY", "VITE_GOOGLE_MAPS_API_KEY", "NEXT_PUBLIC_SENTRY_DSN", "VITE_MAPBOX_TOKEN",
		"VITE_API_KEY", "NEXT_PUBLIC_POSTHOG_KEY", "VITE_SHOW_PASSWORD_RESET", "NEXT_PUBLIC_OPENAI_MODEL",
		"OPENAI_API_KEY",             // no public prefix: it stays on the server
		"DATABASE_URL", "SECRET_KEY", // same
		"NEXT_PUBLIC_MYSECRET",             // whole segments only
		"VITE_OPENAIKEY",                   // not the OPENAI segment
		"VITE_NOTOPENAI_KEY",               // same
		"VITE_PUBLIC_SECRET_KEY",           // PUBLIC segment
		"NEXT_PUBLIC_PUBLIC_SECRET",        // same
		"VITE_SUPABASE_ANON_SECRET",        // ANON segment
		"VITE_SITE_SECRET",                 // SITE segment
		"VITE_PUBLISHABLE_PASSWORD",        // PUBLISHABLE segment
		"VITE_", "NEXT_PUBLIC_", "PUBLIC_", // nothing after the prefix
		"VITE_OPENAI",              // provider without KEY or TOKEN
		"VITE_OPENAI_KEY_ID",       // does not end in KEY
		"VITE_DATABASE_URL_PUBLIC", // PUBLIC segment, and not the end
		"VITE_DATABASE_URLS",
		"vite_openai_api_key", "NEXT_PUBLICOPENAI_API_KEY", "MY_VITE_OPENAI_API_KEY",
	}
	for _, name := range silent {
		assert.False(t, isPrivateName(name), name)
	}
}

func TestKindOf(t *testing.T) {
	code := []string{"a.js", "src/a.JSX", "a.ts", "a.tsx", "a.mjs", "a.cjs", "a.mts", "a.cts", "a.vue", "a.svelte", "a.astro", "app/page.tsx"}
	for _, f := range code {
		assert.Equal(t, codeFile, kindOf(f), f)
	}
	env := []string{".env", "web/.env", ".env.local", ".env.example", ".env.production.local", "a/.ENV.development"}
	for _, f := range env {
		assert.Equal(t, envFile, kindOf(f), f)
	}
	skipped := []string{
		"node_modules/x/a.js", "web/node_modules/a.js", "dist/a.js", "build/a.js", "out/a.js", ".next/a.js", ".nuxt/a.js",
		".svelte-kit/a.js", "vendor/a.js", "src/__tests__/a.ts", "a.test.ts", "a.spec.js", "a.min.js",
		".envrc", "env.ts.bak", "a.py", "a.go", "README.md", "env", "dist/.env",
	}
	for _, f := range skipped {
		assert.Equal(t, notEligible, kindOf(f), f)
	}
}

// names returns the names of the hits as "NAME@line".
func names(hits []hit) []string {
	var out []string
	for _, h := range hits {
		out = append(out, fmt.Sprintf("%s@%d", h.name, h.line))
	}
	return out
}

func TestCodeHits(t *testing.T) {
	for name, tc := range map[string]struct {
		file, src string
		want      []string
	}{
		"process.env dot":          {"a.ts", "const k = process.env.NEXT_PUBLIC_A_KEY", []string{"NEXT_PUBLIC_A_KEY@1"}},
		"process.env optional":     {"a.ts", "\n\nconst k = process.env?.NEXT_PUBLIC_A_KEY", []string{"NEXT_PUBLIC_A_KEY@3"}},
		"bracket double quotes":    {"a.js", `const k = process.env["VITE_A"]`, []string{"VITE_A@1"}},
		"bracket single quotes":    {"a.js", `const k = process.env[ 'VITE_A' ]`, []string{"VITE_A@1"}},
		"bracket optional":         {"a.js", `const k = process.env?.["VITE_A"]`, []string{"VITE_A@1"}},
		"bracket template":         {"a.js", "const k = process.env[`VITE_A`]", []string{"VITE_A@1"}},
		"import.meta.env":          {"a.ts", "x(import.meta.env.VITE_A, import.meta.env?.VITE_B, import.meta.env['VITE_C'])", []string{"VITE_A@1", "VITE_B@1", "VITE_C@1"}},
		"destructuring":            {"a.ts", "const {\n  VITE_A,\n  VITE_B: renamed,\n  VITE_C = 'x',\n  ...rest\n} = import.meta.env", []string{"VITE_A@2", "VITE_B@3", "VITE_C@4"}},
		"destructuring process":    {"a.ts", "let { NEXT_PUBLIC_A } = process.env;", []string{"NEXT_PUBLIC_A@1"}},
		"destructuring nested":     {"a.ts", "const { a: { VITE_A } } = import.meta.env", nil},
		"destructuring other":      {"a.ts", "const { VITE_A } = config.env", nil},
		"destructuring a property": {"a.ts", "const { VITE_A } = process.env.FOO", []string{"FOO@1"}},
		"line comment":             {"a.ts", "// process.env.VITE_A\n  * process.env.VITE_B\n/* process.env.VITE_C */\n# process.env.VITE_D", nil},
		"trailing comment":         {"a.ts", "run() // process.env.VITE_A", nil},
		"block comment":            {"a.ts", "/*\nprocess.env.VITE_A\n*/\nconst x = process.env.VITE_B", []string{"VITE_B@4"}},
		"inline block comment":     {"a.ts", "a(/* process.env.VITE_A */ 1)", nil},
		"html comment":             {"a.vue", "<!-- import.meta.env.VITE_A -->\n<!--\nimport.meta.env.VITE_B\n-->\n{{ import.meta.env.VITE_C }}", []string{"VITE_C@5"}},
		"mentioned in a string":    {"a.ts", `const doc = "set process.env.VITE_A first"; const b = 'import.meta.env.VITE_B'`, nil},
		"mentioned in a template":  {"a.ts", "const doc = `use process.env.VITE_A`", nil},
		"read inside a template":   {"a.ts", "const u = `https://x/${process.env.VITE_A}/y`", []string{"VITE_A@1"}},
		"url with slashes":         {"a.ts", `const u = "http://x"; const k = process.env.VITE_A`, []string{"VITE_A@1"}},
		"not an env read":          {"a.ts", "const process = {}; myprocess.env.VITE_A; foo.process.env.VITE_B; process.environment.VITE_C", nil},
		"just the name":            {"a.ts", "const name = 'VITE_A'; const y = VITE_B", nil},
		"sveltekit static":         {"a.svelte", "<script>\n  import { PUBLIC_A, PUBLIC_B as b } from '$env/static/public';\n</script>", []string{"PUBLIC_A@2", "PUBLIC_B@2"}},
		"sveltekit dynamic":        {"a.ts", "import { env } from '$env/dynamic/public';\nconst k = env.PUBLIC_A + env?.PUBLIC_B + env['PUBLIC_C'];", []string{"env@1", "PUBLIC_A@2", "PUBLIC_B@2", "PUBLIC_C@2"}},
		"env without sveltekit":    {"a.ts", "const k = env.PUBLIC_A;\nimport { PUBLIC_B } from './x';", nil},
		"sveltekit private":        {"a.ts", "import { OPENAI_API_KEY } from '$env/static/private';\nconst k = env.PUBLIC_A", nil},
		"sveltekit commented":      {"a.ts", "// import { env } from '$env/dynamic/public';\nconst k = env.PUBLIC_A", nil},
		"quote in a regex line":    {"a.ts", "const r = /'/;\nconst k = process.env.VITE_A", []string{"VITE_A@2"}},
		"crlf":                     {"a.ts", "a\r\nconst k = process.env.VITE_A\r\n", []string{"VITE_A@2"}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, names(codeHits(tc.file, []byte(tc.src))))
		})
	}
}

func TestEnvHits(t *testing.T) {
	src := "# NEXT_PUBLIC_COMMENT=1\n" +
		"NEXT_PUBLIC_A=value-one\n" +
		"  export VITE_B = value two\r\n" +
		"VITE_C=\n" +
		"not a name=1\n" +
		"1BAD=1\n" +
		"VITE_NO_EQUALS\n" +
		"  # VITE_D=1\n" +
		"export   VITE_E=\"q\"\n"
	assert.Equal(t, []string{"NEXT_PUBLIC_A@2", "VITE_B@3", "VITE_C@4", "VITE_E@9"}, names(envHits([]byte(src))))
}

// fakeFS is the injected reader.
type fakeFS map[string]any // string content or error

func (f fakeFS) read(name string) ([]byte, error) {
	switch v := f[name].(type) {
	case string:
		return []byte(v), nil
	case error:
		return nil, v
	default:
		return nil, os.ErrNotExist
	}
}

func browserRun(t *testing.T, cfg config.Config, files fakeFS, tracked []string, untracked ...string) Result {
	t.Helper()
	sc := cleanScanners()
	sc.ReadFile = files.read
	// go.mod keeps the dependency area from adding gaps of its own.
	return Run(cfg, fakeRepo{tracked: append([]string{"go.mod"}, tracked...), untracked: untracked}, sc)
}

func TestBrowser_FindsAKeyInCodeAndEnvFiles(t *testing.T) {
	const secret = "sk-this-value-must-never-be-printed"
	fs := fakeFS{
		"src/b.tsx":    "const a = 1\nfetch(process.env.NEXT_PUBLIC_OPENAI_API_KEY)",
		"src/a.ts":     "const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY\nconst s = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY\n\nx(process.env['NEXT_PUBLIC_OPENAI_API_KEY'])",
		".env.example": "NEXT_PUBLIC_OPENAI_API_KEY=" + secret + "\nNEXT_PUBLIC_SUPABASE_ANON_KEY=" + secret,
		"web/.env":     "NEXT_PUBLIC_OPENAI_API_KEY=" + secret,
	}
	res := browserRun(t, config.DefaultConfig(), fs, []string{"src/b.tsx", "src/a.ts", ".env.example"}, "web/.env")

	require.Len(t, res.Blocking, 1)
	item := res.Blocking[0]
	assert.Equal(t, "CRITICAL", item.Severity)
	assert.Equal(t, "Clave privada visible en el navegador: NEXT_PUBLIC_OPENAI_API_KEY", item.Title)
	assert.Equal(t, []string{"src/a.ts:1", "src/a.ts:4", "src/b.tsx:2", ".env.example:1", "web/.env:1"}, item.Where, "code first, then env files, in a stable order")
	assert.Contains(t, item.Why, "NEXT_PUBLIC_")
	assert.Contains(t, item.Why, "no leyó el valor")
	assert.Contains(t, item.Fix[0], "revócala")
	assert.Contains(t, item.Fix[1], "`OPENAI_API_KEY`")
	assert.Contains(t, item.Fix[2], "mueve también esa llamada")
	assert.Contains(t, item.Fix[3], "pipelineguard accept "+item.ID)
	assert.NotContains(t, res.Clean, areaBrowser)

	for _, out := range []string{Text(res), ForAgent(res)} {
		assert.NotContains(t, out, secret)
		assert.Contains(t, out, "src/a.ts:1")
	}
}

func TestBrowser_ExpoSaysApp(t *testing.T) {
	res := browserRun(t, config.DefaultConfig(), fakeFS{"app.ts": "process.env.EXPO_PUBLIC_OPENAI_API_KEY"}, []string{"app.ts"})
	require.Len(t, res.Blocking, 1)
	assert.Equal(t, "Clave privada visible en la app: EXPO_PUBLIC_OPENAI_API_KEY", res.Blocking[0].Title)
	assert.NotContains(t, res.Blocking[0].Why, "navegador")
	assert.NotContains(t, strings.Join(res.Blocking[0].Fix, "\n"), "navegador")
}

func TestBrowser_OneItemPerNameInStableOrder(t *testing.T) {
	fs := fakeFS{"a.ts": "process.env.VITE_ZED_SECRET\nprocess.env.VITE_ALPHA_SECRET"}
	first := browserRun(t, config.DefaultConfig(), fs, []string{"a.ts"})
	require.Len(t, first.Blocking, 2)
	assert.Contains(t, first.Blocking[0].Title, "VITE_ZED_SECRET")
	assert.Equal(t, []string{"a.ts:1"}, first.Blocking[0].Where)
	for range 5 {
		assert.Equal(t, first, browserRun(t, config.DefaultConfig(), fs, []string{"a.ts"}))
	}
}

func TestBrowser_CleanOnlyWhenSomethingWasExamined(t *testing.T) {
	fs := fakeFS{"src/a.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY"}
	res := browserRun(t, config.DefaultConfig(), fs, []string{"src/a.ts"})
	assert.Contains(t, res.Clean, areaBrowser)
	assert.Empty(t, res.Gaps)

	env := browserRun(t, config.DefaultConfig(), fakeFS{".env.example": "VITE_X=1"}, []string{".env.example"})
	assert.Contains(t, env.Clean, areaBrowser)
}

func TestBrowser_NoEligibleFilesSaysNothing(t *testing.T) {
	sc := cleanScanners()
	sc.ReadFile = func(string) ([]byte, error) { t.Fatal("nothing should be read"); return nil, nil }
	res := Run(config.DefaultConfig(), fakeRepo{tracked: []string{"go.mod", "main.go", "app.py", "node_modules/x/a.js", "dist/b.js", "a.test.ts", "c.min.js"}}, sc)
	assert.NotContains(t, res.Clean, areaBrowser)
	assert.Empty(t, res.Gaps)
	assert.NotContains(t, Text(res), areaBrowser)
	assert.NotContains(t, ForAgent(res), areaBrowser)
	assert.Zero(t, res.Ignored)
}

func TestBrowser_DeletedAndNonRegularFilesAreNotErrors(t *testing.T) {
	fs := fakeFS{"gone.ts": os.ErrNotExist, "link.ts": ErrNotRegular, "wrapped.ts": fmt.Errorf("open: %w", os.ErrNotExist)}
	res := browserRun(t, config.DefaultConfig(), fs, []string{"gone.ts", "link.ts", "missing.ts"}, "wrapped.ts")
	assert.Empty(t, res.Gaps)
	assert.NotContains(t, res.Clean, areaBrowser, "nothing was examined")
}

func TestBrowser_UnreadableFileIsAFailedGap(t *testing.T) {
	fs := fakeFS{"a.ts": errors.New("permission denied\nsecond line"), "b.ts": "process.env.VITE_ANTHROPIC_API_KEY"}
	res := browserRun(t, config.DefaultConfig(), fs, []string{"a.ts", "b.ts"})
	require.Len(t, res.Gaps, 1)
	assert.True(t, res.Gaps[0].Failed)
	assert.True(t, res.Failed())
	assert.Contains(t, res.Gaps[0].Why, "a.ts (permission denied second line)")
	assert.Len(t, res.Blocking, 1, "the other file is still reviewed")

	only := browserRun(t, config.DefaultConfig(), fakeFS{"a.ts": errors.New("boom")}, []string{"a.ts"})
	assert.True(t, only.Failed())
	assert.NotContains(t, only.Clean, areaBrowser)
}

func TestBrowser_TooLargeFileIsAGapButNotAFailure(t *testing.T) {
	fs := fakeFS{"big.js": ErrTooLarge, "a.ts": "const x = 1"}
	res := browserRun(t, config.DefaultConfig(), fs, []string{"big.js", "a.ts"})
	require.Len(t, res.Gaps, 1)
	assert.False(t, res.Gaps[0].Failed)
	assert.False(t, res.Failed())
	assert.Contains(t, res.Gaps[0].Why, "big.js")
	assert.Contains(t, res.Gaps[0].Why, "1 MiB")
	assert.NotContains(t, res.Clean, areaBrowser, "an incomplete review is not clean")
}

func TestBrowser_MissingReaderIsAFailure(t *testing.T) {
	res := Run(config.DefaultConfig(), fakeRepo{tracked: []string{"a.ts"}}, cleanScanners())
	assert.True(t, res.Failed())
}

func TestBrowser_FilesFailureAddsNoSecondGap(t *testing.T) {
	sc := cleanScanners()
	sc.ReadFile = func(string) ([]byte, error) { t.Fatal("no files to read"); return nil, nil }
	res := Run(config.DefaultConfig(), fakeRepo{err: errors.New("not a repo")}, sc)
	assert.Len(t, res.Gaps, 2, "the existing gaps only: files, and the scanners that need git")
	for _, g := range res.Gaps {
		assert.NotEqual(t, areaBrowser, g.What)
	}
}

func TestBrowser_IgnorePaths(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.IgnorePaths = []string{"examples/", "*.stories.tsx"}
	fs := fakeFS{
		"examples/a.ts":        "process.env.VITE_OPENAI_API_KEY",
		"examples/.env":        "VITE_OPENAI_API_KEY=1",
		"b.stories.tsx":        "process.env.VITE_OPENAI_API_KEY",
		"examples/harmless.ts": "process.env.VITE_API_KEY",
		"src/a.ts":             "const x = 1",
	}
	files := []string{"examples/a.ts", "examples/.env", "b.stories.tsx", "examples/harmless.ts", "src/a.ts"}

	res := browserRun(t, cfg, fs, files)
	// Three files hide a browser finding; examples/.env is also a sensitive file.
	assert.Equal(t, 4, res.Ignored, "one per ignored file that would have produced a finding")
	assert.Empty(t, res.Blocking)
	assert.NotContains(t, res.Clean, areaBrowser, "ignored findings are not a clean area")

	// A key in a file that is not ignored is reported, with only its own places.
	fs["src/a.ts"] = "process.env.VITE_OPENAI_API_KEY"
	res = browserRun(t, cfg, fs, files)
	require.Len(t, res.Blocking, 1)
	assert.Equal(t, []string{"src/a.ts:1"}, res.Blocking[0].Where)
	assert.Equal(t, 4, res.Ignored)

	// Only ignored files: nothing was examined, and nothing is said except the count.
	only := browserRun(t, cfg, fakeFS{"examples/harmless.ts": "x"}, []string{"examples/harmless.ts"})
	assert.NotContains(t, only.Clean, areaBrowser)
	assert.Zero(t, only.Ignored)

	// A read error in an ignored file is not reported.
	cfg.IgnorePaths = []string{"examples/"}
	broken := browserRun(t, cfg, fakeFS{"examples/a.ts": errors.New("boom"), "src/a.ts": "x"}, []string{"examples/a.ts", "src/a.ts"})
	assert.Empty(t, broken.Gaps)
}

func TestBrowserSecrets_DuplicateAndUnsortedFiles(t *testing.T) {
	fs := fakeFS{"a.ts": "process.env.VITE_X_SECRET"}
	res := browserSecrets([]string{"a.ts", "a.ts"}, ignore.Matcher{}, fs.read)
	require.Len(t, res.items, 1)
	assert.Equal(t, []string{"a.ts:1"}, res.items[0].Where)
}

func TestBrowser_PathsAreSanitized(t *testing.T) {
	file := "src/\x1b[31mevil\nline.ts"
	res := browserRun(t, config.DefaultConfig(), fakeFS{file: "process.env.VITE_X_SECRET"}, []string{file})
	require.Len(t, res.Blocking, 1)
	assert.NotContains(t, res.Blocking[0].Where[0], "\n")
	assert.NotContains(t, res.Blocking[0].Where[0], "\x1b")
}

func TestReadProjectFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	require.NoError(t, os.WriteFile("ok.ts", []byte("hello"), 0o644))
	require.NoError(t, os.WriteFile("big.ts", make([]byte, maxBrowserFileSize+1), 0o644))
	require.NoError(t, os.WriteFile("edge.ts", make([]byte, maxBrowserFileSize), 0o644))
	require.NoError(t, os.Mkdir("dir.ts", 0o755))
	symlink(t, "ok.ts", "link.ts")

	data, err := ReadProjectFile("ok.ts")
	require.NoError(t, err)
	assert.Equal(t, "hello", string(data))
	_, err = ReadProjectFile("edge.ts")
	assert.NoError(t, err)
	_, err = ReadProjectFile("big.ts")
	assert.ErrorIs(t, err, ErrTooLarge)
	_, err = ReadProjectFile("link.ts")
	assert.ErrorIs(t, err, ErrNotRegular, "symlinks are never followed")
	_, err = ReadProjectFile("dir.ts")
	assert.ErrorIs(t, err, ErrNotRegular)
	_, err = ReadProjectFile(filepath.Join("nope", "a.ts"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

// symlink creates a symlink, or skips the test where that needs a privilege the
// machine does not give (Windows without developer mode).
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlinks on this Windows machine: %v", err)
		}
		require.NoError(t, err)
	}
}
