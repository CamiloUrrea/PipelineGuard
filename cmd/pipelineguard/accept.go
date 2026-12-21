package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"pipelineguard/internal/accept"
	"pipelineguard/internal/check"
)

// acceptOptions are the arguments of `pipelineguard accept`.
type acceptOptions struct {
	id         string
	reason     string
	until      string
	configPath string
	offline    bool
}

// maxTitleLen is the longest title written to the file.
const maxTitleLen = 150

var trailingLine = regexp.MustCompile(`:\d+$`)

// runAccept reruns the review of `check`, finds the item with the given ID and
// records all its current findings in .pipelineguard-accepted.yml. Exit codes: 0
// accepted, 2 anything else (nothing is written).
func runAccept(opts acceptOptions, now time.Time, stdout, stderr io.Writer) int {
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(stderr, "pipelineguard: "+format+"\n", a...) }

	// Cheap checks first: a typo in the flags must not cost a scan.
	if err := accept.ValidateReason(opts.reason); err != nil {
		say("--reason: %v", err)
		return 2
	}
	until := opts.until
	if until == "" {
		until = accept.DefaultUntil(now)
	}
	if err := accept.ValidateUntil(until, now); err != nil {
		say("--until: %v", err)
		return 2
	}

	proj, ok := openProject(opts.configPath, now, stderr)
	if !ok {
		return 2
	}
	result := proj.review(opts.offline, stderr)

	out, err := acceptItem(result, opts.id, opts.reason, until, proj.acceptedPath, now)
	if err != nil {
		say("%v", err)
		if result.Failed() {
			say("algún paso de la revisión falló, así que el hallazgo puede no haberse encontrado. Mira `pipelineguard check`.")
		}
		return 2
	}
	if result.Failed() {
		say("aviso: algún paso de la revisión falló. Se aceptó igual porque encontré el ID, pero el resto del proyecto no se revisó por completo.")
	}
	if _, err := io.WriteString(stdout, out); err != nil {
		say("writing to stdout: %v", err)
		return 2
	}
	return 0
}

// acceptItem records the item of result with the given ID in the file at path
// and returns what to tell the person.
func acceptItem(result check.Result, id, reason, until, path string, now time.Time) (string, error) {
	var item *check.Item
	for _, list := range [][]check.Item{result.Blocking, result.Review} {
		for i := range list {
			if id != "" && list[i].ID == id {
				item = &list[i]
			}
		}
	}
	if item == nil {
		return "", fmt.Errorf("no hay ningún hallazgo con el ID %q. Ejecuta `pipelineguard check` para ver los IDs de ahora", oneLineArg(id))
	}

	entry := accept.Entry{ID: item.ID, Title: entryTitle(*item), Reason: reason, Until: until, Keys: item.Keys}
	updated, err := accept.Add(path, entry, now)
	if err != nil {
		return "", err
	}

	file := filepath.Base(path)
	var b strings.Builder
	verb := "Aceptado"
	if updated {
		verb = "Aceptación renovada"
	}
	fmt.Fprintf(&b, "%s: %s\n", verb, entry.Title)
	fmt.Fprintf(&b, "  ID: %s (%d hallazgo(s))\n", item.ID, len(item.Keys))
	fmt.Fprintf(&b, "  Hasta: %s, inclusive. Después vuelve a aparecer.\n", until)
	fmt.Fprintf(&b, "  Archivo: %s. Súbelo a git con tu próximo commit para que tu equipo y la CI vean lo mismo.\n", file)
	for _, k := range item.Keys {
		if strings.HasPrefix(k, "gitleaks:") {
			b.WriteString("\nAceptar no hace segura una clave real: si es real, revócala y crea una nueva.\n")
			break
		}
	}
	return b.String(), nil
}

// entryTitle names the item and where it is, without line numbers or commits.
func entryTitle(item check.Item) string {
	title := item.Title
	if len(item.Where) > 0 {
		place, _, _ := strings.Cut(item.Where[0], " (")
		title += " en " + trailingLine.ReplaceAllString(place, "")
	}
	title = oneLineArg(title)
	if utf8.RuneCountInString(title) > maxTitleLen {
		title = string([]rune(title)[:maxTitleLen-1]) + "…"
	}
	return title
}

// oneLineArg makes text from the command line or the repository safe to print.
func oneLineArg(s string) string {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(clean), " ")
}

func newAcceptCmd() *cobra.Command {
	var opts acceptOptions

	cmd := &cobra.Command{
		Use:   "accept <id> --reason \"texto\"",
		Short: "Acepta un hallazgo que ya revisaste, con un motivo y una fecha",
		Long: "Repite la revisión de `check`, busca el hallazgo con ese ID y lo anota en\n" +
			accept.FileName + " con tu motivo, hasta una fecha. Mientras valga, no aparece, pero se cuenta.\n" +
			"Cuando vence, vuelve a aparecer. Sube el archivo a git: revísalo como código.\n\n" +
			"Aceptar un hallazgo oculta ese hallazgo, no los demás: otra clave, otra\n" +
			"vulnerabilidad o el mismo problema en otro archivo se siguen mostrando.\n" +
			"Aceptar una clave real no la hace segura: revócala.\n\n" +
			"Sale con 0 si lo aceptó y 2 si no pudo.",
		Example: "  pipelineguard accept pg-1a2b3c4d --reason \"Es un valor falso del tutorial\"\n" +
			"  pipelineguard accept pg-1a2b3c4d --reason \"Clave ya revocada\" --until 2027-01-31",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, args []string) error {
			opts.id = args[0]
			os.Exit(runAccept(opts, time.Now(), os.Stdout, os.Stderr))
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.reason, "reason", "", "por qué se acepta, en una línea de hasta 200 caracteres (obligatorio)")
	cmd.Flags().StringVar(&opts.until, "until", "", "último día de la aceptación, AAAA-MM-DD (por defecto, 90 días; máximo 1 año)")
	cmd.Flags().StringVar(&opts.configPath, "config", defaultConfigPath,
		"ruta al archivo de configuración .pipelineguard.yml")
	cmd.Flags().BoolVar(&opts.offline, "offline", false,
		"no usa internet: trivy usa la base de vulnerabilidades que ya tenga")
	return cmd
}
