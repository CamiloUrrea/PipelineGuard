package check

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/ignore"
	"pipelineguard/internal/parsers"
)

// idPlaceholder stands for the ID of an item in its own Fix steps.
const idPlaceholder = "<ID>"

// acceptAdvice is the last step of a secret: how to stop seeing it once it is
// known to be fake or revoked.
const acceptAdvice = "Si es un valor falso, o cuando ya la hayas revocado, ejecuta `pipelineguard accept " + idPlaceholder + " --reason \"...\"`."

const whySecret = "Quien vea el repositorio puede usar esta clave como si fuera tú: leer datos, gastar tu saldo o borrar recursos."

// provider describes where a kind of secret is revoked.
type provider struct {
	// rulePrefix matches the beginning of the gitleaks rule id.
	rulePrefix string
	name       string
	revoke     string
	// note is an optional extra step, for secrets that are often not secret.
	note string
}

var providers = []provider{
	{rulePrefix: "github", name: "Token de GitHub", revoke: "https://github.com/settings/tokens"},
	{rulePrefix: "gitlab", name: "Token de GitLab", revoke: "https://gitlab.com/-/user_settings/personal_access_tokens"},
	{rulePrefix: "openai", name: "Clave de OpenAI", revoke: "https://platform.openai.com/api-keys"},
	{rulePrefix: "anthropic", name: "Clave de Anthropic", revoke: "https://console.anthropic.com/settings/keys"},
	{rulePrefix: "aws", name: "Clave de AWS", revoke: "https://console.aws.amazon.com/iam/"},
	{rulePrefix: "stripe", name: "Clave de Stripe", revoke: "https://dashboard.stripe.com/apikeys"},
	{rulePrefix: "gcp", name: "Clave de Google", revoke: "https://console.cloud.google.com/apis/credentials",
		note: "Si es la clave web de Firebase, es pública por diseño: no hace falta revocarla, pero restringe qué dominios y APIs pueden usarla."},
	{rulePrefix: "private-key", name: "Clave privada"},
	{rulePrefix: "jwt", name: "Token JWT",
		note: "Si es la clave `anon` de Supabase, es pública por diseño: no hace falta revocarla, pero comprueba que tus tablas tengan RLS. La `service_role` nunca debe publicarse."},
}

// SecretItems explains secrets the same way `check` does, for other commands.
func SecretItems(findings []parsers.Finding) []Item { return secretItems(findings) }

// secretItems groups secrets by file and kind: the same line edited in ten
// commits is one problem, not ten.
func secretItems(findings []parsers.Finding) []Item {
	type key struct{ file, rule string }
	groups := make(map[key][]parsers.Finding)
	var order []key
	for _, f := range findings {
		k := key{f.File, f.Rule}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}

	items := make([]Item, 0, len(order))
	for _, k := range order {
		items = append(items, secretItem(k.rule, groups[k]))
	}
	return items
}

func secretItem(rule string, group []parsers.Finding) Item {
	p := provider{name: "Posible clave (" + oneLine(rule) + ")"}
	for _, candidate := range providers {
		if strings.HasPrefix(rule, candidate.rulePrefix) {
			p = candidate
			break
		}
	}

	committed, present := false, false
	var where, keys []string
	for _, f := range group {
		committed = committed || f.Commit != ""
		present = present || !f.LineGone
		where = append(where, secretLocation(f))
		if key := accept.KeyFor(f); key != "" {
			keys = append(keys, key)
		}
	}

	revoke := "Revoca la clave en el servicio que la emitió y crea una nueva. Hazlo primero: borrarla del código no basta."
	if p.revoke != "" {
		revoke = "Revoca la clave en " + p.revoke + " y crea una nueva. Hazlo primero: borrarla del código no basta."
	}
	why := whySecret
	if !committed {
		why = "Todavía no está en un commit, así que estás a tiempo. Si la publicas, cualquiera podrá usarla."
		revoke = "Si ya compartiste este archivo o esta clave, revócala y crea una nueva."
	}

	var fix []string
	if p.note != "" {
		fix = append(fix, p.note)
	}
	fix = append(fix, revoke)
	if present {
		fix = append(fix, "Saca el valor del código: guárdalo en un archivo `.env` ignorado por git y léelo desde una variable de entorno.")
	}
	if committed {
		fix = append(fix, "La clave seguirá en el historial de git. Una vez revocada, ya no sirve, así que no hace falta reescribirlo.")
	}
	if len(keys) > 0 {
		fix = append(fix, acceptAdvice)
	}

	return Item{Severity: group[0].Severity, Title: p.name, Where: where, Why: why, Fix: fix, Keys: uniqueSorted(keys)}
}

func secretLocation(f parsers.Finding) string {
	at := fmt.Sprintf("%s:%d", oneLine(f.File), f.Line)
	switch {
	case f.Commit == "":
		return at + " (sin commit)"
	case f.LineGone:
		return fmt.Sprintf("%s (commit %s; ya no está en esa línea, pero sigue en el historial)", at, shortCommit(f.Commit))
	default:
		return fmt.Sprintf("%s (commit %s)", at, shortCommit(f.Commit))
	}
}

func shortCommit(id string) string { return id[:min(len(id), 10)] }

// dependencyItems groups vulnerabilities by dependency, because one upgrade
// solves all of them.
func dependencyItems(findings []parsers.Finding) []Item {
	type key struct{ file, pkg, version string }
	groups := make(map[key][]parsers.Finding)
	var order []key
	for _, f := range findings {
		k := key{f.File, f.Package, f.InstalledVersion}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}

	items := make([]Item, 0, len(order))
	for _, k := range order {
		group := groups[k]
		item := Item{
			Title: fmt.Sprintf("Dependencia vulnerable: %s %s", oneLine(k.pkg), oneLine(k.version)),
			Where: []string{oneLine(k.file)},
		}
		var ids, unfixed, keys []string
		target := ""
		for _, f := range group {
			keys = append(keys, accept.KeyFor(f))
			if item.Severity == "" || parsers.SeverityRank(f.Severity) > parsers.SeverityRank(item.Severity) {
				item.Severity = f.Severity
			}
			if !slices.Contains(ids, f.Rule) {
				ids = append(ids, f.Rule)
			}
			fixed := nearestFix(f.InstalledVersion, f.FixedVersion)
			if fixed == "" {
				unfixed = append(unfixed, f.Rule)
			} else if target == "" || compareVersions(fixed, target) > 0 {
				target = fixed
			}
		}

		item.Why = fmt.Sprintf("Tiene %d vulnerabilidad(es) conocida(s): %s.", len(ids), strings.Join(limit(ids, 5), ", "))
		if target != "" {
			// Upgrading a package the user never installed is not something they
			// can just do: point to the dependency that brings it in.
			if parents := group[0].RequiredBy; len(parents) > 0 {
				names := oneLine(strings.Join(limit(parents, 3), ", "))
				item.Fix = append(item.Fix,
					fmt.Sprintf("No la instalaste tú: la trae %s. Actualiza eso primero y repite la revisión.", names),
					fmt.Sprintf("Si sigue apareciendo, espera a que la actualicen o fuerza %s %s con tu gestor de paquetes (`overrides` en npm y pnpm, `resolutions` en yarn).", oneLine(k.pkg), oneLine(target)))
			} else {
				item.Fix = append(item.Fix, fmt.Sprintf("Actualiza %s a %s o una versión posterior y vuelve a probar tu proyecto.", oneLine(k.pkg), oneLine(target)))
			}
			if major(target) != major(k.version) {
				item.Fix = append(item.Fix, fmt.Sprintf("Pasar de %s a %s es un cambio de versión mayor: puede romper algo.", oneLine(k.version), oneLine(target)))
			}
		}
		if len(unfixed) > 0 {
			item.Fix = append(item.Fix, fmt.Sprintf("Aún no hay corrección para %s. Comprueba si te afecta o busca una alternativa.", strings.Join(limit(unfixed, 5), ", ")))
		}
		item.Keys = uniqueSorted(keys)
		items = append(items, item)
	}
	return items
}

// nearestFix picks, from trivy's list of fixed versions (one per maintained
// branch), the lowest one above installed.
func nearestFix(installed, fixed string) string {
	best := ""
	for candidate := range strings.SplitSeq(fixed, ",") {
		candidate = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(candidate), ">=^~ "))
		if candidate == "" || compareVersions(candidate, installed) <= 0 {
			continue
		}
		if best == "" || compareVersions(candidate, best) < 0 {
			best = candidate
		}
	}
	return best
}

// compareVersions compares dotted versions number by number. It is only used to
// choose which version to recommend; a pre-release suffix ("1.0.0-rc.1") sorts
// before the same version without it.
func compareVersions(a, b string) int {
	coreA, preA, _ := strings.Cut(strings.TrimPrefix(a, "v"), "-")
	coreB, preB, _ := strings.Cut(strings.TrimPrefix(b, "v"), "-")
	partsA, partsB := strings.Split(coreA, "."), strings.Split(coreB, ".")
	for i := range max(len(partsA), len(partsB)) {
		x, y := "0", "0"
		if i < len(partsA) {
			x = partsA[i]
		}
		if i < len(partsB) {
			y = partsB[i]
		}
		nx, errX := strconv.Atoi(x)
		ny, errY := strconv.Atoi(y)
		if errX != nil || errY != nil {
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
			continue
		}
		if nx != ny {
			return nx - ny
		}
	}
	switch {
	case preA == preB:
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	default:
		return strings.Compare(preA, preB)
	}
}

func major(version string) string {
	m, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), ".")
	return m
}

// sensitiveFiles finds files that usually hold secrets and are, or are about to
// be, in git. gitleaks already reports the keys it recognizes inside them; this
// covers the values it cannot recognize, such as a database password. That is
// why they are worth a review but are never CRITICAL.
func sensitiveFiles(tracked, untracked []string) []Item {
	var items []Item
	for _, f := range tracked {
		if isSensitive(f) {
			items = append(items, Item{
				Severity: "HIGH",
				Title:    "Archivo sensible dentro de git",
				Where:    []string{oneLine(f)},
				Keys:     []string{accept.FileKey(f)},
				Why:      "Este tipo de archivo suele tener contraseñas o claves, y cualquiera que vea el repositorio puede leerlo.",
				Fix: []string{
					"Ábrelo. Si solo tiene valores públicos o de ejemplo, puedes dejarlo.",
					"Si tiene algún secreto real, revócalo o cámbialo primero.",
					fmt.Sprintf("Sácalo de git sin borrarlo de tu equipo con `git rm --cached %s` y agrégalo a `.gitignore`.", shellQuote(oneLine(f))),
				},
			})
		}
	}
	for _, f := range untracked {
		if isSensitive(f) {
			items = append(items, Item{
				Severity: "MEDIUM",
				Title:    "Archivo sensible sin ignorar",
				Where:    []string{oneLine(f)},
				Keys:     []string{accept.FileKey(f)},
				Why:      "Todavía no está en git, pero un `git add .` lo subiría con las contraseñas o claves que tenga.",
				Fix:      []string{"Agrégalo a `.gitignore` antes del próximo commit."},
			})
		}
	}
	return items
}

var (
	privateKeyNames    = []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
	keyStoreExtensions = []string{".p12", ".pfx", ".jks", ".keystore"}
	exampleMarkers     = []string{"example", "sample", "template", "dist", "defaults", "ejemplo", "test"}
)

func isSensitive(file string) bool {
	name := strings.ToLower(path.Base(file))
	if slices.Contains(privateKeyNames, name) {
		return true
	}
	// Android's debug keystore is public: every install ships the same password.
	if slices.Contains(keyStoreExtensions, path.Ext(name)) {
		return name != "debug.keystore"
	}
	// .dev.vars is Cloudflare's equivalent of .env.
	for _, base := range []string{".env", ".dev.vars"} {
		if name == base {
			return true
		}
		if suffix, ok := strings.CutPrefix(name, base+"."); ok {
			return !slices.ContainsFunc(strings.Split(suffix, "."), func(part string) bool {
				return slices.Contains(exampleMarkers, part)
			})
		}
	}
	return false
}

// lockFiles maps each manifest trivy cannot read on its own to the files that
// make its dependencies readable.
var lockFiles = map[string][]string{
	"package.json":   {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"},
	"pyproject.toml": {"poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "requirements.txt"},
}

// otherManifests are files trivy reads directly.
var otherManifests = []string{
	"requirements.txt", "pipfile.lock", "go.mod", "cargo.lock", "gemfile.lock",
	"composer.lock", "pom.xml", "gradle.lockfile", "packages.lock.json", "pubspec.lock", "mix.lock",
}

// dependencyGaps lists dependencies that no scanner could see: trivy silently
// skips a package.json without a lock file, which would look like a clean one.
func dependencyGaps(files []string) []Gap {
	gaps, _ := dependencyGapsIgnoring(files, ignore.Matcher{})
	return gaps
}

// dependencyGapsIgnoring is dependencyGaps for a project with ignore_paths: a
// manifest that ignored matches is not reported, and neither does it count as a
// file trivy can read. It returns how many gaps were hidden that way. Lock files
// still count as present when ignored, because they are still next to the
// manifest.
func dependencyGapsIgnoring(files []string, ignored ignore.Matcher) (gaps []Gap, hidden int) {
	present := make(map[string]bool, len(files))
	readable := false
	for _, f := range files {
		present[f] = true
		if ignored.Match(f) {
			continue
		}
		name := strings.ToLower(path.Base(f))
		readable = readable || slices.Contains(otherManifests, name)
		for _, locks := range lockFiles {
			readable = readable || slices.Contains(locks, name)
		}
	}

	for _, f := range files {
		locks, ok := lockFiles[path.Base(f)]
		if !ok || hasLock(f, locks, present) {
			continue
		}
		if ignored.Match(f) {
			hidden++
			continue
		}
		gaps = append(gaps, Gap{
			What: "Dependencias de " + oneLine(f),
			Why:  "falta el archivo que fija sus versiones (por ejemplo, " + locks[0] + "). Instala las dependencias para generarlo y súbelo a git",
		})
	}
	if len(gaps) == 0 && hidden == 0 && !readable {
		gaps = append(gaps, Gap{What: areaDeps, Why: "no encontré archivos de dependencias que trivy sepa leer"})
	}
	return gaps, hidden
}

// hasLock looks for a lock file next to the manifest or in any parent folder,
// where monorepos keep it.
func hasLock(manifest string, locks []string, present map[string]bool) bool {
	for dir := path.Dir(manifest); ; dir = path.Dir(dir) {
		for _, lock := range locks {
			if present[path.Join(dir, lock)] {
				return true
			}
		}
		if dir == "." || dir == "/" {
			return false
		}
	}
}

// sortBySeverity puts the most severe items first. Ties are sorted by place and
// title because gitleaks reports its findings in a different order on every run.
func sortBySeverity(items []Item) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		return cmp.Or(
			parsers.SeverityRank(b.Severity)-parsers.SeverityRank(a.Severity),
			slices.Compare(a.Where, b.Where),
			strings.Compare(a.Title, b.Title),
		) < 0
	})
}

// uniqueSorted returns the non-empty values, sorted and without repeats.
func uniqueSorted(values []string) []string {
	out := slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// limit keeps the first n values and says how many were left out.
func limit(values []string, n int) []string {
	if len(values) <= n {
		return values
	}
	return append(slices.Clone(values[:n]), fmt.Sprintf("y %d más", len(values)-n))
}

// oneLine makes text that comes from the repository or a tool safe to print:
// no line breaks and no terminal control characters.
func oneLine(s string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(clean), " ")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
