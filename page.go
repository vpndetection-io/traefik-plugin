package vpndetection

import (
	"html"
	"strings"
)

// phrases is how a refusal names each signal.
var phrases = map[string]string{
	"vpn":      "through a VPN",
	"tor":      "through Tor",
	"pubproxy": "through a proxy",
	"resproxy": "through a proxy",
	"mobproxy": "through a proxy",
	"dcproxy":  "through a proxy",
	"ispproxy": "through a proxy",
	"relay":    "through a privacy relay such as iCloud Private Relay",
	"hosting":  "from a hosting or cloud network",
	"smtp":     "from a mail server",
}

// reason is the sentence a refused visitor reads, ending in what they can do about it where there is something.
func reason(signals []string) string {
	if contains(signals, "unavailable") {
		return "This site couldn't check your connection just now. Try again in a minute."
	}
	var named []string
	off := ""
	for _, signal := range signals {
		phrase, ok := phrases[signal]
		if !ok || contains(named, phrase) {
			continue
		}
		named = append(named, phrase)
		if signal != "hosting" && signal != "smtp" {
			off = " Turn it off and reload the page."
		}
	}
	if len(named) == 0 {
		return "This site doesn't accept connections from the network you're on."
	}
	list := named[len(named)-1]
	if len(named) > 1 {
		list = strings.Join(named[:len(named)-1], ", ") + " or " + list
	}
	return "This site doesn't accept connections " + list + "." + off
}

func refusalPage(message, ip string) string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Access denied</title>
<style>
:root { color-scheme: light dark; --fg: #1b1f24; --muted: #5b6470; --bg: #ffffff; --line: #d9dee4; }
@media (prefers-color-scheme: dark) { :root { --fg: #e6e9ed; --muted: #9aa4af; --bg: #14171b; --line: #2b3138; } }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.55 system-ui, sans-serif; }
main { max-width: 34rem; margin: 12vh auto; padding: 0 16px; }
h1 { font-size: 1.6rem; line-height: 1.25; margin: 0 0 1rem; }
code { font-size: 0.92em; overflow-wrap: anywhere; }
.details { color: var(--muted); font-size: 0.9rem; border-top: 1px solid var(--line); padding-top: 1rem; }
</style>
</head>
<body><main>
<h1>Access denied</h1>
<p>` + html.EscapeString(message) + `</p>
<p class="details">Your IP address: <code>` + html.EscapeString(ip) + `</code></p>
</main></body>
</html>
`
}
