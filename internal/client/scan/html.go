package scan

import (
	"fmt"
	"html/template"
	"strings"
	"time"
)

// pageTemplate is the report. html/template escapes every host-supplied value for the place it lands in, and the style is
// static text, so nothing a host sends can add script or style to the page.
var pageTemplate = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>tlmaccess scan {{.Date}}</title>
<style>
body { font: 14px/20px system-ui, sans-serif; margin: 0 auto; max-width: 1080px; padding: 24px; color: #1a1a1a; }
table { border-collapse: collapse; width: 100%; margin-bottom: 24px; }
th, td { text-align: left; vertical-align: top; padding: 6px 10px; border-top: 1px solid #ccc; }
th { color: #555; font-weight: 400; }
code { font-size: 12px; word-break: break-all; }
.muted { color: #555; }
.root { color: #a00; font-weight: 600; }
</style></head>
<body>
<h1>Ways into your servers</h1>
<p class="muted">Read over your own SSH on {{.Date}}. Nothing was installed or changed on the servers, and nothing left this machine.
Your login, and any sudo, show in each server's own logs, as any SSH session does.</p>
<p>{{.Counts}}</p>
{{range .Notes}}<p class="muted">{{.}}</p>{{end}}
{{range .Hosts}}<h2>{{.Name}}</h2>
{{if .Skipped}}<p class="muted">This server could not be read: {{.Skipped}}</p>{{else}}
<p class="muted">{{.Count}}{{range .Settings}} <strong>{{.}}</strong>{{end}}</p>
{{if .CantRead}}<p>Could not read:</p><ul>{{range .CantRead}}<li>{{.What}} ({{.Why}})</li>{{end}}</ul>{{end}}
{{if .Ways}}<table><thead><tr><th>Account</th><th>How it gets in</th><th>Name and fingerprint</th><th>Last used</th><th>Reaches root</th><th>What to do</th></tr></thead><tbody>
{{range .Ways}}<tr><td>{{.Account}}</td><td>{{.Kind}}</td><td>{{.Name}}{{if .Detail}} <span class="muted">({{.Detail}})</span>{{end}}{{if .Fingerprint}}<br><code class="muted">{{.Fingerprint}}</code>{{end}}</td>
<td>{{.Last}}</td><td>{{if .RootWhy}}<span class="root">{{.RootWhy}}</span>{{else}}<span class="muted">{{$.RootCell}}</span>{{end}}</td><td>{{.Advice}}</td></tr>
{{end}}</tbody></table>{{else}}<p class="muted">No ways in were found{{if .CantRead}} in what could be read{{end}}.</p>{{end}}
{{if .Local}}<h3>Other ways to root on {{.Name}}</h3><table><thead><tr><th>Found</th><th>What to do</th></tr></thead><tbody>
{{range .Local}}<tr><td>{{.Text}}</td><td>{{.Advice}}</td></tr>{{end}}</tbody></table>{{end}}
{{end}}{{end}}
</body></html>
`))

type pageData struct {
	Date, Counts, RootCell string
	Notes                  []string
	Hosts                  []pageHost
}

type pageHost struct {
	Name, Skipped, Count string
	Settings             []string
	CantRead             []Unread
	Ways                 []pageWay
	Local                []Finding
}

type pageWay struct{ Account, Kind, Name, Detail, Fingerprint, Last, RootWhy, Advice string }

// HTML renders the report. It lists who can reach root, so the caller writes it with mode 0600.
func HTML(reports []HostReport, now time.Time) (string, error) {
	t := countReports(reports)
	d := pageData{Date: now.Format("2006-01-02"), RootCell: "no", Counts: t.sentence()}
	if !t.judged {
		d.RootCell = "not judged yet"
	}
	for _, r := range reports {
		h := pageHost{Name: r.Name, Skipped: r.Skipped}
		if r.Skipped == "" {
			h.Count, h.Settings, h.CantRead, h.Local = plural(len(r.Ways), "way in", "ways in"), r.Settings, r.CantRead, r.Local
			for _, w := range r.Ways {
				h.Ways = append(h.Ways, pageWay{w.Account, w.Kind, w.Name, w.Detail, w.Fingerprint, w.Last.Short(now), w.RootWhy, w.Advice})
			}
		}
		d.Hosts = append(d.Hosts, h)
	}
	for _, s := range Shared(reports, now) {
		d.Notes = append(d.Notes, fmt.Sprintf("On every server: %s (%s), %s.", s.Name, s.Fingerprint, s.Last))
	}
	var b strings.Builder
	if err := pageTemplate.Execute(&b, d); err != nil {
		return "", fmt.Errorf("scan: render the report: %w", err)
	}
	return b.String(), nil
}
