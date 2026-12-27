package vpndetection

import (
	"net/http"
	"strings"
)

// record is what is known of one address.
type record struct {
	// flags holds each signal the answer has. One it leaves out isn't in your plan or your databases, which is not
	// the same as false.
	flags       map[string]bool
	vpnProvider string
	// verifiedBot is whether a bot's operator vouches for the address, as Google does for Googlebot's, and hasBots
	// whether the answer says so at all.
	verifiedBot bool
	hasBots     bool
	// sparesLost is whether the file that names the relays or the genuine bots was there and can't be read now, so
	// that nobody is refused for what those are too.
	sparesLost bool
}

// proxySignals are the proxies the X-VPNDetection-Proxy header answers for together.
var proxySignals = []string{"pubproxy", "resproxy", "mobproxy", "dcproxy", "ispproxy"}

// dropRecord takes away every X-VPNDetection header a visitor sent, spelled with underscores or dots too, which some
// servers read as dashes. That is what lets the service behind Traefik trust the ones it gets. One named in Connection
// goes too: a proxy drops the headers named there on the way to the service, so on Traefik 2.11.0 and 3.0.0 a visitor
// on a VPN could have had its mark taken off. Later releases clean Connection themselves.
func dropRecord(headers http.Header) {
	for name := range headers {
		if isRecord(name) {
			delete(headers, name)
		}
	}
	named := strings.Split(strings.Join(headers.Values("Connection"), ","), ",")
	kept := make([]string, 0, len(named))
	for _, name := range named {
		if name = strings.TrimSpace(name); !isRecord(name) {
			kept = append(kept, name)
		}
	}
	if len(kept) == len(named) {
		return
	}
	headers.Del("Connection")
	if len(kept) > 0 {
		headers.Set("Connection", strings.Join(kept, ", "))
	}
}

func isRecord(name string) bool {
	return strings.HasPrefix(strings.Map(dashed, strings.ToLower(name)), "x-vpndetection")
}

// dashed takes any mark for a dash, since a server may: PHP reads an underscore and a dot as one, and lighttpd every mark.
func dashed(r rune) rune {
	if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
		return r
	}
	return '-'
}

// setHeaders sets a header for each thing that is known, and none for the rest.
func (r *record) setHeaders(headers http.Header, matched []string) {
	set := func(name, value string) {
		if value != "" {
			headers.Set(name, printable(value))
		}
	}
	set("X-VPNDetection-VPN", r.oneOrZero("vpn"))
	set("X-VPNDetection-VPN-Provider", r.vpnProvider)
	set("X-VPNDetection-Proxy", r.oneOrZero(proxySignals...))
	set("X-VPNDetection-Tor", r.oneOrZero("tor"))
	set("X-VPNDetection-Relay", r.oneOrZero("relay"))
	set("X-VPNDetection-Hosting", r.oneOrZero("hosting"))
	set("X-VPNDetection-Matched", strings.Join(matched, ","))
}

// printable is a value with no control character, which would fail the whole request.
func printable(value string) string {
	return strings.Map(func(letter rune) rune {
		if letter < ' ' || letter == 0x7f {
			return ' '
		}
		return letter
	}, value)
}

// oneOrZero is 1 where any of the signals holds, 0 where none of those known does, and empty where none is known.
func (r *record) oneOrZero(signals ...string) string {
	value := ""
	for _, signal := range signals {
		if holds, known := r.flags[signal]; known {
			if holds {
				return "1"
			}
			value = "0"
		}
	}
	return value
}
