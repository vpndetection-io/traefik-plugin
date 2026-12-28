package vpndetection

import (
	"errors"
	"net"
	"net/http"
	"strings"
)

// visitor is the address a request comes from: the connection's own, or, where that is a trusted proxy's, the last
// address in X-Forwarded-For that isn't one. An address further left is whatever the visitor wrote there. A proxy that
// names nobody there speaks for itself, as in a health check, and isOwn says so.
func visitor(req *http.Request, proxies []*net.IPNet) (address net.IP, isOwn bool) {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	ip := parseIP(host)
	if ip == nil || !isProxy(ip, proxies) {
		return ip, false
	}
	// A repeated header is one list, each line after the one before it.
	hops := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	isOwn = true
	for i := len(hops) - 1; i >= 0; i-- {
		hop := parseHop(strings.TrimSpace(hops[i]))
		if hop == nil {
			break
		}
		ip = hop
		isOwn = false
		if !isProxy(ip, proxies) {
			break
		}
	}
	return ip, isOwn
}

// worker is where anybody's Cloudflare Worker calls from: in the ranges Cloudflare publishes for its proxies, and none.
// https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-connecting-ip
var worker = net.ParseIP("2a06:98c0:3600::103")

func isProxy(ip net.IP, proxies []*net.IPNet) bool {
	return !ip.Equal(worker) && inRanges(ip, proxies)
}

// parseIP reads an address without its zone, an IPv4-mapped one as the IPv4 address it carries.
func parseIP(text string) net.IP {
	if i := strings.IndexByte(text, '%'); i >= 0 {
		text = text[:i]
	}
	ip := net.ParseIP(text)
	if four := ip.To4(); four != nil {
		return four
	}
	return ip
}

// parseHop reads an address of X-Forwarded-For, which some proxies write with its port: Azure's Application Gateway
// does.
func parseHop(text string) net.IP {
	if ip := parseIP(strings.Trim(text, "[]")); ip != nil {
		return ip
	}
	host, _, err := net.SplitHostPort(text)
	if err != nil {
		return nil
	}
	return parseIP(host)
}

func parseRanges(setting string, entries []string) ([]*net.IPNet, error) {
	ranges := make([]*net.IPNet, 0, len(entries))
	for _, entry := range trimmed(entries) {
		text := entry
		if !strings.Contains(text, "/") {
			ip := parseIP(text)
			if ip == nil {
				return nil, errors.New(`vpndetection: ` + setting + ` names "` + entry + `", which is not an address or a range`)
			}
			text = ip.String() + "/32"
			if ip.To4() == nil {
				text = ip.String() + "/128"
			}
		}
		_, network, err := net.ParseCIDR(text)
		if err != nil {
			return nil, errors.New(`vpndetection: ` + setting + ` names "` + entry + `", which is not an address or a range`)
		}
		ranges = append(ranges, network)
	}
	return ranges, nil
}

func inRanges(ip net.IP, ranges []*net.IPNet) bool {
	for _, network := range ranges {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// sharedAddresses is a carrier's own side of its NAT, 100.64.0.0/10 (RFC 6598), which net.IP.IsPrivate leaves out. It
// is written out because Yaegi panics where a function uses a package's variable that ParseCIDR set along with others.
var sharedAddresses = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

func isPublic(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedAddresses.Contains(ip)
}

// trimmed drops the empty entries a label's list leaves behind, such as after a last comma.
func trimmed(entries []string) []string {
	kept := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry = strings.TrimSpace(entry); entry != "" {
			kept = append(kept, entry)
		}
	}
	return kept
}
