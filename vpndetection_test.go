package vpndetection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// paid is an answer as the API serves it on a paid plan, as far as the plugin reads it, and free the same address's on
// the free plan.
const (
	paid = `{"ip":"185.65.134.1","is_bogon":false,"is_vpn":true,"is_tor":false,"is_relay":false,"is_resproxy":false,
		"is_dcproxy":false,"is_mobproxy":false,"is_ispproxy":false,"is_pubproxy":false,"is_hosting":true,"is_smtp":false,
		"vpn":{"provider":"mullvad","provider_name":"Mullvad","confidence":"high"},"bot":{}}`
	free = `{"ip":"185.65.134.1","is_bogon":false,"is_vpn":true,"is_tor":false,"is_relay":false}`
	// keyless is an answer past the lookups that say is_vpn without a key.
	keyless = `{"ip":"185.65.134.1","is_bogon":false,"is_tor":false,"is_relay":false}`
)

// api stands in for the VPNDetection API.
type api struct {
	*httptest.Server
	mu     sync.Mutex
	calls  []*http.Request
	body   string
	status int
	delay  time.Duration
}

func newAPI(t *testing.T, body string) *api {
	a := &api{body: body, status: http.StatusOK}
	a.Server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		a.mu.Lock()
		a.calls = append(a.calls, req)
		body, status, delay := a.body, a.status, a.delay
		a.mu.Unlock()
		time.Sleep(delay)
		rw.WriteHeader(status)
		_, _ = rw.Write([]byte(body))
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *api) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

// site stands in for the service behind Traefik, keeping the last request it got.
type site struct {
	mu  sync.Mutex
	got *http.Request
}

func (s *site) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	s.got = req
	s.mu.Unlock()
	rw.WriteHeader(http.StatusOK)
}

func build(t *testing.T, change func(*Config)) (http.Handler, *site) {
	t.Helper()
	config := CreateConfig()
	change(config)
	behind := &site{}
	handler, err := New(context.Background(), behind, config, "test")
	if err != nil {
		t.Fatal(err)
	}
	return handler, behind
}

func withAPI(a *api, change func(*Config)) func(*Config) {
	return func(config *Config) {
		config.APIKey, config.BaseURL = "test-key", a.URL
		if change != nil {
			change(config)
		}
	}
}

func visit(handler http.Handler, from string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/page", nil)
	req.RemoteAddr = from
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rw := httptest.NewRecorder()
	handler.ServeHTTP(rw, req)
	return rw
}

func TestSettingsThatAreWrong(t *testing.T) {
	cases := map[string]func(*Config){
		"set apiKey, or databases":                  func(c *Config) {},
		"both set: set one of them":                 func(c *Config) { c.APIKey, c.Databases = "k", "testdata" },
		`block names "proxies"`:                     func(c *Config) { c.APIKey, c.Block = "k", []string{"proxies"} },
		`copy it again from the console`:            func(c *Config) { c.APIKey = "\u201ck\u201d" },
		`action is "deny"`:                          func(c *Config) { c.APIKey, c.Action = "k", "deny" },
		`trustedProxies names "10.0.0.0/33"`:        func(c *Config) { c.APIKey, c.TrustedProxies = "k", []string{"10.0.0.0/33"} },
		`allowIps names "office"`:                   func(c *Config) { c.APIKey, c.AllowIPs = "k", []string{"office"} },
		"holds no VPNDetection MMDB file":           func(c *Config) { c.Databases = "scripts" },
		"timeoutMs and cacheSize are whole numbers": func(c *Config) { c.APIKey, c.TimeoutMs = "k", 0 },
	}
	for want, change := range cases {
		config := CreateConfig()
		change(config)
		_, err := New(context.Background(), &site{}, config, "test")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
}

func TestAPITellsTheSiteWhoTheVisitorIs(t *testing.T) {
	a := newAPI(t, paid)
	handler, behind := build(t, withAPI(a, nil))
	rw := visit(handler, "185.65.134.1:4242", map[string]string{"X-VPNDetection-VPN": "0", "X-VPNDetection-Matched": "forged"})
	if rw.Code != http.StatusOK {
		t.Fatalf("answered %d", rw.Code)
	}
	want := map[string]string{
		"VPN": "1", "VPN-Provider": "mullvad", "Proxy": "0", "Tor": "0", "Relay": "0", "Hosting": "1", "Matched": "", "Error": "",
	}
	for name, value := range want {
		if got := behind.got.Header.Get("X-VPNDetection-" + name); got != value {
			t.Errorf("X-VPNDetection-%s is %q, want %q", name, got, value)
		}
	}
	call := a.calls[0]
	if call.URL.Path != "/185.65.134.1" || call.Header.Get("Authorization") != "Bearer test-key" ||
		!strings.HasPrefix(call.Header.Get("User-Agent"), "vpndetection-traefik/") {
		t.Errorf("asked %s as %q", call.URL.Path, call.Header.Get("User-Agent"))
	}
	visit(handler, "185.65.134.1:4243", nil)
	if a.count() != 1 {
		t.Errorf("one address took %d lookups", a.count())
	}
}

func TestAFieldThePlanLeavesOutIsAbsent(t *testing.T) {
	handler, behind := build(t, withAPI(newAPI(t, free), func(c *Config) {
		c.Block = []string{"tor", "hosting", "resproxy"}
	}))
	if rw := visit(handler, "185.65.134.1:1", nil); rw.Code != http.StatusOK {
		t.Fatalf("answered %d", rw.Code)
	}
	for _, name := range []string{"VPN-Provider", "Proxy", "Hosting", "Matched"} {
		if _, set := behind.got.Header[http.CanonicalHeaderKey("X-VPNDetection-"+name)]; set {
			t.Errorf("X-VPNDetection-%s is set", name)
		}
	}
	if tor, vpn := behind.got.Header.Get("X-VPNDetection-Tor"), behind.got.Header.Get("X-VPNDetection-VPN"); tor != "0" || vpn != "1" {
		t.Errorf("Tor is %q and VPN %q", tor, vpn)
	}
	handler, behind = build(t, withAPI(newAPI(t, keyless), func(c *Config) { c.Block = []string{"vpn"} }))
	if rw := visit(handler, "185.65.134.1:1", nil); rw.Code != http.StatusOK {
		t.Fatalf("an answer with no is_vpn answered %d", rw.Code)
	}
	if _, set := behind.got.Header[http.CanonicalHeaderKey("X-VPNDetection-VPN")]; set {
		t.Error("X-VPNDetection-VPN is set by an answer with no is_vpn")
	}
}

func TestARuleThatCanNeverMatchIsNamedOnce(t *testing.T) {
	folder := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("testdata", "tor_ip_v1.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "tor.mmdb"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	config := CreateConfig()
	config.Databases = folder
	config.Block = []string{"tor", "vpn", "hosting"}
	handler, err := New(context.Background(), &site{}, config, "unanswered")
	if err != nil {
		t.Fatal(err)
	}
	if rw := visit(handler, "8.8.8.8:1", nil); rw.Code != http.StatusOK {
		t.Errorf("answered %d", rw.Code)
	}
	warned.mu.Lock()
	defer warned.mu.Unlock()
	said := []string{}
	for message := range warned.seen {
		if strings.HasPrefix(message, "unanswered ") {
			said = append(said, strings.Join(strings.Fields(message)[1:4], " "))
		}
	}
	sort.Strings(said)
	if got := strings.Join(said, " "); got != "block names hosting, block names vpn, nothing says which nothing says which" {
		t.Errorf("the log names %s", got)
	}
}

func TestRules(t *testing.T) {
	relay := strings.NewReplacer(`"is_relay":false`, `"is_relay":true`, `"is_vpn":true`, `"is_vpn":false`).Replace(paid)
	pooled := strings.NewReplacer(`"is_resproxy":false`, `"is_resproxy":true`, `"is_pubproxy":false`, `"is_pubproxy":true`).Replace(relay)
	gateway := strings.Replace(paid, `"is_relay":false`, `"is_relay":true`, 1)
	bot := strings.Replace(paid, `"bot":{}`, `"bot":{"provider":"google","verified":true}`, 1)
	cases := []struct {
		name, body, want string
		change           func(*Config)
	}{
		{"a signal", paid, "vpn", func(c *Config) { c.Block = []string{"VPN", "tor", " "} }},
		{"several", paid, "vpn,hosting", func(c *Config) { c.Block = []string{"vpn", "tor", "hosting", "vpn"} }},
		{"a free key's answer", free, "vpn", func(c *Config) { c.Block = []string{"vpn", "hosting"} }},
		{"a relay on a hosting network", relay, "", func(c *Config) { c.Block = []string{"hosting"} }},
		{"a relay", relay, "relay", func(c *Config) { c.Block = []string{"hosting", "relay"} }},
		{"a relay in a proxy pool", pooled, "", func(c *Config) { c.Block = []string{"resproxy", "pubproxy", "hosting"} }},
		{"a relay that is in VPN IP too", gateway, "", func(c *Config) { c.Block = []string{"vpn", "tor", "smtp", "hosting"} }},
		{"a relay in a proxy pool, named", pooled, "relay", func(c *Config) { c.Block = []string{"resproxy", "relay"} }},
		{"a verified bot", bot, "", func(c *Config) { c.Block = []string{"vpn", "hosting"} }},
	}
	for _, tt := range cases {
		a := newAPI(t, tt.body)
		handler, behind := build(t, withAPI(a, func(c *Config) { tt.change(c); c.Action = "log" }))
		visit(handler, "185.65.134.1:1", nil)
		if got := behind.got.Header.Get("X-VPNDetection-Matched"); got != tt.want {
			t.Errorf("%s: matched %q, want %q", tt.name, got, tt.want)
		}
		refusing, behind := build(t, withAPI(a, tt.change))
		rw := visit(refusing, "185.65.134.1:1", nil)
		if refused := rw.Code == http.StatusForbidden; refused != (tt.want != "") || refused == (behind.got != nil) {
			t.Errorf("%s: answered %d", tt.name, rw.Code)
		}
	}
}

func TestARefusal(t *testing.T) {
	a := newAPI(t, paid)
	handler, _ := build(t, withAPI(a, func(c *Config) { c.Block = []string{"vpn"} }))
	page := visit(handler, "185.65.134.1:1", map[string]string{"Accept": "text/html,*/*"})
	if page.Code != 403 || page.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(page.Body.String(), "through a VPN. Turn it off and reload the page.") {
		t.Errorf("answered %d: %s", page.Code, page.Body)
	}
	if call := visit(handler, "185.65.134.1:1", nil); call.Body.String() != `{"error":"access denied"}` {
		t.Errorf("answered %s", call.Body)
	}
	own, _ := build(t, withAPI(a, func(c *Config) { c.Block, c.BlockMessage = []string{"vpn"}, "<b>No</b>" }))
	if page := visit(own, "185.65.134.1:1", map[string]string{"Accept": "text/html"}); !strings.Contains(page.Body.String(), "&lt;b&gt;No&lt;/b&gt;") {
		t.Error("your own message is not escaped")
	}
	down := newAPI(t, paid)
	down.status = 500
	unsure, _ := build(t, withAPI(down, func(c *Config) { c.FailClosed, c.BlockMessage = true, "Turn your VPN off" }))
	if page := visit(unsure, "185.65.134.1:1", map[string]string{"Accept": "text/html"}); page.Code != 403 ||
		strings.Contains(page.Body.String(), "Turn your VPN off") || !strings.Contains(page.Body.String(), "Try again in a minute") {
		t.Errorf("one nobody could look up reads %s", page.Body)
	}
	for signals, want := range map[string]string{
		"hosting":     "from a hosting or cloud network.",
		"unavailable": "Try again in a minute", "tor,dcproxy,resproxy": "through Tor or through a proxy. Turn it off",
	} {
		if got := reason(strings.Split(signals, ",")); !strings.Contains(got, want) {
			t.Errorf("%s reads %q", signals, got)
		}
	}
}

func TestALookupThatFails(t *testing.T) {
	cases := map[string]func(*api){
		"unauthorized":   func(a *api) { a.status = 401 },
		"quota_exceeded": func(a *api) { a.status = 429 },
		"server_error":   func(a *api) { a.body = "<html>" },
		"network":        func(a *api) { a.delay = 300 * time.Millisecond },
	}
	for want, change := range cases {
		a := newAPI(t, paid)
		change(a)
		handler, behind := build(t, withAPI(a, func(c *Config) { c.Block, c.TimeoutMs = []string{"vpn"}, 100 }))
		rw := visit(handler, "185.65.134.1:1", nil)
		if rw.Code != http.StatusOK || behind.got.Header.Get("X-VPNDetection-Error") != want {
			t.Errorf("%s: answered %d, error %q", want, rw.Code, behind.got.Header.Get("X-VPNDetection-Error"))
		}
		visit(handler, "185.65.134.1:1", nil)
		if a.count() != 1 {
			t.Errorf("%s: asked %d times for two requests", want, a.count())
		}
		closed, _ := build(t, withAPI(a, func(c *Config) { c.FailClosed, c.TimeoutMs = true, 100 }))
		if rw := visit(closed, "185.65.134.1:1", nil); rw.Code != http.StatusForbidden {
			t.Errorf("%s: failClosed answered %d", want, rw.Code)
		}
	}
}

func TestLookupsRestInAnOutage(t *testing.T) {
	a := newAPI(t, paid)
	c := newClient("k", a.URL, time.Second, time.Hour, 100)
	ask := func(ip, want string) {
		t.Helper()
		got := ""
		if _, err := c.lookup(ip); err != nil {
			got = errorKind(err)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	a.status = 500
	ask("45.33.32.1", "server_error")
	ask("45.33.32.2", "server_error")
	a.status = 200
	ask("45.33.32.3", "")
	a.status = 500
	for _, ip := range []string{"45.33.32.4", "45.33.32.5", "45.33.32.6", "45.33.32.7", "45.33.32.8"} {
		ask(ip, "server_error")
	}
	if a.count() != 6 {
		t.Errorf("asked %d times, want 6: three failures in a row, and then none", a.count())
	}
	a.status = 200
	c.until = time.Now()
	ask("45.33.32.9", "")
	a.status = 401
	for _, ip := range []string{"45.33.33.1", "45.33.33.2", "45.33.33.3", "45.33.33.4"} {
		ask(ip, "unauthorized")
	}
	if a.count() != 11 {
		t.Errorf("asked %d times, want 11: a key the API refuses is no outage", a.count())
	}
}

func TestWhoIsNotLookedUp(t *testing.T) {
	a := newAPI(t, paid)
	handler, behind := build(t, withAPI(a, func(c *Config) {
		c.AllowIPs, c.AllowPaths = []string{"203.0.113.0/24", "2001:db8::1"}, []string{"/health"}
	}))
	for _, from := range []string{"203.0.113.9:1", "[2001:db8::1]:1", "10.0.0.1:1", "[::1]:1", "100.64.0.1:1", "nonsense"} {
		visit(handler, from, map[string]string{"X-VPNDetection-Tor": "0"})
		if behind.got.Header.Get("X-VPNDetection-Tor") != "" {
			t.Errorf("%s kept a forged header", from)
		}
	}
	at := func(target, from string) {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = from
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	at("/health/live", "185.65.134.1:1")
	if a.count() != 0 {
		t.Errorf("%d lookups", a.count())
	}
	evasions := []string{
		"/health/../admin", "/health/..%2Fadmin", "/health/%2e%2e/admin", `/health/..%5Cadmin`, "/health/..;/admin",
		"/health/..;x=1/admin", "/health/%2e%09%2e/admin", "/health/..%00x", "/health/..%3f", "/health/%252e%252e/admin",
		"/health/%252e%252e%00x", "/health/%25%30%30.%2500./admin", "/health/..%20HTTP/1.1%0d%0aX:", "/health/..%7f/admin", "/healt",
		"/health/%c0%ae%c0%ae/admin", "/health/%25u002e%25u002e/admin", "/health/..%e0%2580%25af", "/health/%25c%25000%25ae/admin",
		"/health/%ef%bc%8e%ef%bc%8e/admin", "/health/..%ef%bc%8fadmin", "/health/%e0%40%ae%e0%40%ae/admin",
		"/health/%e2%80%a5/admin", "/health/..%e2%88%95admin", "/health/%ef%b9%92%ef%b9%92/admin", "/health/..%ef%bc%852fadmin",
		"/health/%ef%b8%b0/admin", "/health/%25%ef%bc%92e%25%ef%bc%92e/admin", "/health/..%c2%a5admin", "/health/..%ef%bc%9b/admin",
		"/health/..%cd%be/admin", "/health/%e0%00%ae%e0%00%ae/admin", "/health/..%25uff0fadmin", "/health/..%f8%80%80%80%af",
		"/health/.%e0%2580%25ae/admin", "/health/.%25e0%80%ae/admin", "/health/.%f8%80%80%80%ae/admin",
		"/health/.%fc%80%80%80%80%ae/admin", "/health/%252%00e%252%00e%00x", "/health/..%3Fx",
		"/health/..%c1%1cadmin", "/health/x%c1%1c..%c1%1c..%c1%1cadmin", "/health/%f0%00%00%ae%f0%00%00%ae/admin",
		"/health/%e0%00%80%ae%e0%00%80%ae/admin", "/health/.%ff./admin", "/health/..%ff/admin", "/health/.%c2./admin",
		"/health/..%ef%00%bc%8fadmin", "/health/..%25u00a5admin", "/health/..%c0%25qfadmin", "/health/%c0%25qe%c0%25qe/admin",
		"/health/..%ef%b8%94/admin", "/health/%25%c2%b2e%25%c2%b2e/admin", "/health/%ef%bc%85u002e%ef%bc%85u002e/admin",
		"/health/..%ef%bf%a5admin", "/health/%252525252e%252525252e/admin", "/health%c0%ef%bc%8f..%ef%bc%8fadmin",
		"/health/..%25u00c0%25u00afadmin", "/health/..%25u012fadmin", "/health/..%e0%80%25qfadmin", "/health/%251u%251u/admin",
		"/health/.%ed%a0%80./admin", "/health/.%f4%90%80%80./admin", "/health/.%c2%00%af./admin",
		"/health/.%e2%80%8b./admin", "/health/.%c2%ad./admin", "/health/%25%e3%89%952e%25%e3%89%952e/admin",
		// A control byte decoded before the byte in front of it, a first byte with another's behind it, invisible characters,
		// and look-alikes of two digits and of the letters an old decoder counts on to.
		"/health/x%25c1%1c..%25c1%1c..%25c1%1cadmin", "/health/%c0%c0%ae%c0%c0%ae/admin", "/health/.%ef%b8%8f./admin",
		"/health/.%f3%a0%84%80./admin", "/health/..%25%e2%91%b3/admin", "/health/%e2%85%9f../admin",
		"/health/%c0%25%ef%bd%91e%c0%25%ef%bd%91e/admin", "/health/..%fc" + strings.Repeat("%c2%ad", 150) + "/admin",
		"/health/" + strings.Repeat("a", 5000) + "/../../admin",
		"/health/%25udb40%25udc01%25%25uD835%25uDFD0e%25%25uD835%25uDFD0e/admin", "/health/%c0%ff%ae%c0%ff%ae/admin",
		"/health/%20" + strings.Repeat("a", 5000),
		// Half of a character past U+FFFF, both kinds of byte that a server may drop, and one it reads the path no further than.
		"/health/.%25ud841./admin", "/health/%c0%c0%ff%ae%c0%c0%ff%ae/admin", "/health/%c0%f8%ae%c0%f8%ae/admin",
		"/health/%25u00c0%25u00c0%25u00ae%25u00c0%25u00c0%25u00ae/admin", "/health/..%E9admin",
		"/health/.%80.%E9admin", "/health/%80..%E9admin", "/health/..%80admin",
		"/health/%E9.%E9.%FFadmin", "/health/%FF.%FF.%E9admin", "/health/.%C2.%E9admin", "/health/%E9..%E9admin", "/health/.%E2%80.%E9admin", "/health/%80.%80.%E9admin",
		"/health/%F8.%F8.%FFadmin",
		"/health/%F5.%F5.%FFadmin",
		"/health/%e0%40%ae%e0%40%ae%c0admin", "/health/%F8.%F8.%F5admin",
		"/health/%25uff0e%25ud83d%25ude00%25uff0e/admin",
		"/health/%25uff0e%25uff0e%25ud83d%25ude00admin",
		"/health/%c0%ae%c0%ae%c0%c0admin",
		"/health/%c0%ae%c0%ae%e0%41%a1admin",
		"/health/%25u00ef%25ud841%25udc41%25u00bc%25u008e%25u00ef%25ud841%25udc41%25u00bc%25u008e/admin",
		"/health/.%25ud841%25udc41./admin", "/health/..%25ud83d%25ude00admin",
		"/health/%25u00c0%25ud841%25udc41%25u00ae%25u00c0%25ud841%25udc41%25u00ae/admin",
		"/health/%25u00c0%25ud841%25u00ae%25u00c0%25ud841%25u00ae/admin", "/health/%25u00c0%25u00ae%25u00c0%25u00ae%25ud841x",
	}
	at("/health/a%00b", "185.65.134.1:1")
	at("/health/v1%20.%20final.2", "185.65.134.1:1")
	for _, target := range []string{"/health/caf%C3%A9", "/health/100%25", "/health/%D0%B0", "/health/%E0%A4%85", "/health/%F0%9F%98%80",
		"/health/10%25de.png", "/health/100%25%20des.pdf", "/health/%E2%80%A6", "/health/%e0%a4%b9", "/health/%f0%9f%98%80",
		"/health/50%ef%bc%85.pdf", "/health/2026%ef%bc%8f12.pdf", "/health/1%e2%81%842.png", "/health/f%FCr", "/health/voil%E0",
		"/health/sch%f6n", "/health/100%25%20feedback.pdf", "/health/%ef%bc%91%ef%bc%8e%e3%81%af.pdf", "/health/5%c2%a5.html",
		"/health/%c2%bd.pdf", "/health/%E0%20la%20carte.pdf", "/health/%C0%20propos.pdf", "/health/.well-known/x",
		"/health/r%25C3%25A9sum%25C3%25A9.pdf", "/health/caf%25E9.pdf",
		"/health/l%25u2019%25E9t%25E9.pdf", "/health/x%25E9y%25z%25u00e9w.pdf", "/health/d%25E9j%25E0%2520vu%2520%25u20AC%2520no%25EBl.pdf",
		"/health/.%E9t%E9/x.pdf", "/health/%C9.%20Zola.pdf", "/health/50%25if.%20b.pdf",
		"/health/%C0.%C1.%C8.pdf", "/health/%C9.%C9.%C9tude.pdf", "/health/%FF.%FF.%FFx.pdf",
		"/health/%25uD83D%25uDE00.%25uD83D%25uDE00.%25uD83D%25uDE00x.pdf",
		"/health/%25uD83D%25uDE00.%25uD83D%25uDE00", "/health/%25uD83D%25uDE00./x.pdf", "/health/a/.%25uD83D%25uDE00/x",
		"/health/%8A.%8A.%8Akoda.pdf", "/health/%B2.%B2.%B2%E2%E0%ED.pdf",
		"/health/5%C2%A5.%20Sale.pdf", "/health/.%20notes.txt", "/health/%25u042E%25u0410%25u0420.pdf",
		"/health/" + strings.Repeat("%E6%97%A5", 200) + "%20%ef%bc%91.pdf", "/health/" + strings.Repeat("%D0%B0", 512),
		"/health/" + strings.Repeat("a", 1100) + "%20b.pdf", "/health/" + strings.Repeat("a", 5000)} {
		at(target, "185.65.134.1:1")
	}
	if a.count() != 0 {
		t.Errorf("%d lookups of paths that lead nowhere else", a.count())
	}
	for i, target := range evasions {
		at(target, "185.65.134."+strconv.Itoa(i+1)+":1")
		if a.count() != i+1 {
			t.Errorf("%s was not looked up", target)
		}
	}
}

func TestAnAllowedPathThatEndsInsideAPart(t *testing.T) {
	a := newAPI(t, paid)
	handler, _ := build(t, withAPI(a, func(c *Config) {
		c.AllowPaths = []string{"/files/.", "/files/%u002e", "/files/v1."}
	}))
	asked := 0
	at := func(target string) {
		asked++
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "185.65.134." + strconv.Itoa(asked) + ":1"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	for _, target := range []string{"/files/.a/%25C9./x.pdf", "/files/v1.2/%25C9./x.pdf", "/files/.htaccess",
		"/files/.%20notes.txt", "/files/.%20off%25.txt", "/files/.well-known/x", "/files/...x"} {
		at(target)
	}
	if a.count() != 0 {
		t.Errorf("%d lookups of names that lead nowhere else", a.count())
	}
	for i, target := range []string{"/files/%25u002e%25ud83d%25ude00/secret", "/files/.%25ud83d%25ude00/secret",
		"/files/..%00x", "/files/..%20x", "/files/../admin", "/files/%2e./admin", "/files/..",
		"/files/.%00x", "/files/.%2500x", "/files/%25u002e%00x", "/files/.%20%00x", "/files/.%80%00x", "/files/.%C0%80x",
		"/files/.%25C0%2580x", "/files/.%C0%2580x", "/files/.%2520%00x", "/files/.%F0%80%80%80x", "/files/.%E2%80%8B%00x"} {
		at(target)
		if a.count() != i+1 {
			t.Errorf("%s was not looked up", target)
		}
	}
}

func TestAnAllowedPathThatEndsInAName(t *testing.T) {
	a := newAPI(t, paid)
	handler, _ := build(t, withAPI(a, func(c *Config) { c.AllowPaths = []string{"/assets"} }))
	asked := 0
	at := func(target string) {
		asked++
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "185.65.134." + strconv.Itoa(asked) + ":1"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	for _, target := range []string{"/assets", "/assets/app.js", "/assets-v2/app.js", "/assets.json", "/assets/caf%C3%A9.png",
		"/assets/wait.../a", "/assets/hm..%20a.txt", "/assets/a..b/c"} {
		at(target)
		if a.count() != 0 {
			t.Fatalf("%s was looked up", target)
		}
	}
	for i, target := range []string{"/assets../admin", "/assets..%2Fadmin", "/assets%2e%2e/admin", "/assets/../admin",
		"/assets..", "/assets-v2../admin", "/assets/img../admin", "/assets/img..;/admin", "/assets..%E9/admin", "/assets/img..%E9/admin",
		"/assets-v2..%E9/admin", "/assets/img.%80./admin", "/assets/img..%00x", "/assets/img..%2500x", "/assets-v2..%00x"} {
		at(target)
		if a.count() != i+1 {
			t.Fatalf("%s was not looked up", target)
		}
	}
}

func TestAllowedPathsInEitherOrder(t *testing.T) {
	for _, prefixes := range [][]string{{"/files/.", "/files/"}, {"/files/", "/files/."}} {
		a := newAPI(t, paid)
		handler, _ := build(t, withAPI(a, func(c *Config) { c.AllowPaths = prefixes }))
		req := httptest.NewRequest(http.MethodGet, "/files/.%25ud83d%25ude00/x", nil)
		req.RemoteAddr = "185.65.134.1:1"
		handler.ServeHTTP(httptest.NewRecorder(), req)
		if a.count() != 0 {
			t.Errorf("%v: looked up a path that one of them covers", prefixes)
		}
	}
}

func TestPathOverrideHeaders(t *testing.T) {
	a := newAPI(t, paid)
	handler, behind := build(t, withAPI(a, func(c *Config) {
		c.AllowIPs, c.AllowPaths = []string{"203.0.113.7"}, []string{"/health/"}
	}))
	for i, name := range []string{"X-Original-URL", "X-Rewrite-Url", "X_Original_Url", "x.rewrite.url", "X-Script-Name",
		"x_script.name", "Script-Name", "SCRIPT_NAME", "PATH_INFO", "Path-Info"} {
		req := httptest.NewRequest(http.MethodGet, "/health/live", nil)
		req.RemoteAddr = "185.65.134." + strconv.Itoa(i+1) + ":1"
		req.Header.Set(name, "/status")
		before := a.count()
		behind.got = nil
		handler.ServeHTTP(httptest.NewRecorder(), req)
		if a.count() != before+1 {
			t.Errorf("no lookup with %s", name)
		}
		if behind.got == nil || behind.got.Header.Get(name) != "/status" {
			t.Errorf("%s was lost", name)
		}
		req.RemoteAddr = "203.0.113.7:1"
		before = a.count()
		handler.ServeHTTP(httptest.NewRecorder(), req)
		if a.count() != before {
			t.Errorf("looked up an allowed address with %s", name)
		}
	}
}

func TestAForgedHeaderInAnySpelling(t *testing.T) {
	handler, behind := build(t, withAPI(newAPI(t, paid), func(c *Config) { c.Forward = false }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "185.65.134.1:1"
	req.Header = http.Header{"X_VPNDetection_Proxy": {"0"}, "X.VPNDetection.Tor": {"0"}, "x-vpndetection-vpn": {"0"}, "X-Vpndetection-Anything": {"1"}, "X~VPNDetection~Relay": {"0"}, "X!VPNDetection-Hosting": {"0"}, "Accept": {"*/*"}}
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if len(behind.got.Header) != 1 {
		t.Errorf("the site got %v", behind.got.Header)
	}
}

func TestAVisitorCannotNameOurHeadersInConnection(t *testing.T) {
	handler, behind := build(t, withAPI(newAPI(t, paid), nil))
	cases := map[string]string{
		"X-VPNDetection-VPN, x_vpndetection_matched": "",
		"Upgrade, X~VPNDetection-VPN":                "Upgrade",
		"Upgrade, X-VPNDetection-VPN":                "Upgrade",
		"keep-alive,X-VPNDetection-VPN ,  Upgrade":   "keep-alive, Upgrade",
		"keep-alive, Upgrade":                        "keep-alive, Upgrade",
	}
	for sent, want := range cases {
		visit(handler, "185.65.134.1:1", map[string]string{"Connection": sent})
		if got := behind.got.Header.Get("Connection"); got != want {
			t.Errorf("Connection %q became %q, want %q", sent, got, want)
		}
		if behind.got.Header.Get("X-VPNDetection-VPN") != "1" {
			t.Errorf("Connection %q lost the visitor's own header", sent)
		}
	}
}

func TestANameThatWouldBreakTheRequest(t *testing.T) {
	found := &record{flags: map[string]bool{}, vpnProvider: "example\r\nX-Forged: 1\x7f"}
	headers := http.Header{}
	found.setHeaders(headers, nil)
	if name := headers.Get("X-VPNDetection-VPN-Provider"); name != "example  X-Forged: 1 " {
		t.Errorf("the header is %q", name)
	}
}

func TestTheVisitorBehindProxies(t *testing.T) {
	proxies, err := parseRanges("trustedProxies", []string{"10.0.0.0/8", "173.245.48.0/20", "2001:db8:ff::/48", ""})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ from, forwarded, want string }{
		{"185.65.134.1:1", "", "185.65.134.1"},
		{"185.65.134.1:1", "8.8.8.8", "185.65.134.1"},
		{"10.0.0.1:1", "", "10.0.0.1"},
		{"10.0.0.1:1", "8.8.8.8", "8.8.8.8"},
		{"10.0.0.1:1", "1.1.1.1, 8.8.8.8", "8.8.8.8"},
		{"10.0.0.1:1", "1.1.1.1, 8.8.8.8, 173.245.48.9, 10.0.0.2", "8.8.8.8"},
		{"10.0.0.1:1", "10.0.0.3, 10.0.0.2", "10.0.0.3"},
		{"10.0.0.1:1", "8.8.8.8, unknown", "10.0.0.1"},
		{"10.0.0.1:1", "8.8.8.8:50122", "8.8.8.8"},
		{"10.0.0.1:1", "[2a03:1b20::1]:443", "2a03:1b20::1"},
		{"10.0.0.1:1", "[2a03:1b20::1]", "2a03:1b20::1"},
		{"[2001:db8:ff::1]:1", "2a03:1b20::1", "2a03:1b20::1"},
		{"[::ffff:10.0.0.1]:1", "8.8.8.8", "8.8.8.8"},
		{"[fe80::1%eth0]:1", "8.8.8.8", "fe80::1"},
	}
	for _, tt := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tt.from
		if tt.forwarded != "" {
			req.Header.Set("X-Forwarded-For", tt.forwarded)
		}
		if got, _ := visitor(req, proxies); got.String() != tt.want {
			t.Errorf("%s with %q is %s, want %s", tt.from, tt.forwarded, got, tt.want)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:1"
	req.Header.Add("X-Forwarded-For", "1.1.1.1")
	req.Header.Add("X-Forwarded-For", "8.8.8.8")
	if got, _ := visitor(req, proxies); got.String() != "8.8.8.8" {
		t.Errorf("a repeated header reads %s", got)
	}
}

func TestWarnsWhereNoAnswerNamesRelays(t *testing.T) {
	proxies := &rules{block: []string{"resproxy"}}
	proxies.warn(&record{flags: map[string]bool{"resproxy": true}}, newLogger("no relays"))
	if warned.first("no relays " + relaysUnknown) {
		t.Error("never said that a rule on proxies can refuse a relay")
	}
	proxies.warn(&record{flags: map[string]bool{"resproxy": true, "relay": false}}, newLogger("relays"))
	(&rules{block: []string{"tor"}}).warn(&record{flags: map[string]bool{"tor": true}}, newLogger("tor alone"))
	for _, name := range []string{"relays", "tor alone"} {
		if !warned.first(name + " " + relaysUnknown) {
			t.Errorf("%s: warned for no reason", name)
		}
	}
}

func TestDatabases(t *testing.T) {
	handler, behind := build(t, func(c *Config) { c.Databases, c.Block, c.Action = "testdata", []string{"dcproxy"}, "log" })
	cases := map[string]map[string]string{
		"185.65.134.1:1":      {"VPN": "1", "VPN-Provider": "mullvad", "Proxy": "0", "Tor": "0", "Relay": "0", "Hosting": "1"},
		"8.8.8.8:1":           {"VPN": "0", "VPN-Provider": "", "Hosting": "1"},
		"171.25.193.25:1":     {"Tor": "1", "VPN": "0"},
		"172.225.46.65:1":     {"Relay": "1", "Hosting": "1"},
		"45.33.32.156:1":      {"Proxy": "1", "Matched": ""},
		"45.33.32.157:1":      {"Proxy": "0", "Matched": ""},
		"45.33.32.158:1":      {"Proxy": "1", "Matched": "dcproxy"},
		"[2a03:1b20::1]:1":    {"VPN": "1", "VPN-Provider": "mullvad", "Tor": "0"},
		"[2606:4700::1111]:1": {"VPN": "0", "Tor": "0"},
		"[::ffff:8.8.8.8]:1":  {"Hosting": "1"},
		"223.255.255.255:1":   {"VPN": "0", "Hosting": "0"},
	}
	for from, want := range cases {
		visit(handler, from, nil)
		for name, value := range want {
			if got := behind.got.Header.Get("X-VPNDetection-" + name); got != value {
				t.Errorf("%s: X-VPNDetection-%s is %q, want %q", from, name, got, value)
			}
		}
	}
	bots, behind := build(t, func(c *Config) { c.Databases, c.Block = "testdata", []string{"hosting", "dcproxy"} })
	if rw := visit(bots, "66.249.66.1:1", nil); rw.Code != http.StatusOK || behind.got == nil {
		t.Errorf("a verified bot answered %d", rw.Code)
	}
	if rw := visit(bots, "45.33.32.158:1", nil); rw.Code != http.StatusForbidden {
		t.Errorf("a bot no one vouches for answered %d", rw.Code)
	}
}

// put copies a test database into a folder as a downloader would: whole, then moved into place.
func put(t *testing.T, folder, name, as string, at time.Time) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(folder, as)
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path+".tmp", at, at); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func TestDatabasesFollowTheFolder(t *testing.T) {
	folder := t.TempDir()
	now := time.Now()
	put(t, folder, "tor_ip_v1.mmdb", "tor.mmdb", now)
	d, err := openDatabases(folder, 10, newLogger("test"))
	if err != nil {
		t.Fatal(err)
	}
	flags := func() string {
		// Two statements: Yaegi drops the first where one sets both.
		d.checked = time.Time{}
		d.answers = newCache(10, answerTTL)
		found, err := d.lookup("185.65.134.1")
		text, _ := json.Marshal(found.flags)
		if err != nil {
			return string(text) + " " + errorKind(err) + " " + d.lost
		}
		return string(text)
	}
	check := func(what, want string) {
		if got := flags(); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	check("Tor IP alone", `{"tor":false}`)
	put(t, folder, "vpn_ip_v1.mmdb", "vpn.mmdb", now)
	put(t, folder, "hosting_ip_v1.mmdb", "hosting.mmdb", now)
	check("two files added", `{"hosting":true,"tor":false,"vpn":true}`)
	put(t, folder, "dcproxy_ip_30d_v1.mmdb", "tor.mmdb", now.Add(time.Second))
	check("a file replaced by another database", `{"dcproxy":false,"hosting":true,"vpn":true} database tor_ip`)
	put(t, folder, "tor_ip_v1.mmdb", "tor-of-tomorrow.mmdb", now)
	check("a database back under another name", `{"dcproxy":false,"hosting":true,"tor":false,"vpn":true}`)
	if err := os.WriteFile(filepath.Join(folder, "new"), []byte("cut short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(folder, "new"), filepath.Join(folder, "vpn.mmdb")); err != nil {
		t.Fatal(err)
	}
	check("a file that can't be read, in the place of one that can", `{"dcproxy":false,"hosting":true,"tor":false,"vpn":true}`)
	if err := os.WriteFile(filepath.Join(folder, "hosting.mmdb"), []byte("cut short"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("a file being written over", `{"dcproxy":false,"tor":false,"vpn":true} database hosting_ip`)
	put(t, folder, "hosting_ip_v1.mmdb", "hosting.mmdb", now.Add(time.Second))
	check("the same file, whole again", `{"dcproxy":false,"hosting":true,"tor":false,"vpn":true}`)
	if err := os.Remove(filepath.Join(folder, "hosting.mmdb")); err != nil {
		t.Fatal(err)
	}
	check("a file taken away", `{"dcproxy":false,"tor":false,"vpn":true} database hosting_ip`)
}

func TestADatabaseThatIsLost(t *testing.T) {
	folder := t.TempDir()
	put(t, folder, "tor_ip_v1.mmdb", "tor.mmdb", time.Now())
	put(t, folder, "vpn_ip_v1.mmdb", "vpn.mmdb", time.Now())
	open, behind := build(t, func(c *Config) { c.Databases, c.Block = folder, []string{"tor"} })
	strict, _ := build(t, func(c *Config) { c.Databases, c.Block = folder, []string{"tor", "vpn"} })
	closed, _ := build(t, func(c *Config) { c.Databases, c.Block, c.FailClosed = folder, []string{"tor"}, true })
	if rw := visit(closed, "8.8.8.8:1", nil); rw.Code != http.StatusOK {
		t.Errorf("with both there, failClosed answered %d", rw.Code)
	}
	if err := os.Remove(filepath.Join(folder, "tor.mmdb")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(checkEvery + 100*time.Millisecond)
	if rw := visit(closed, "185.65.134.1:1", nil); rw.Code != http.StatusForbidden {
		t.Errorf("without Tor IP, failClosed answered %d", rw.Code)
	}
	if rw := visit(open, "185.65.134.1:1", nil); rw.Code != http.StatusOK {
		t.Errorf("without Tor IP, a visitor on a VPN got %d", rw.Code)
	}
	if vpn, failure := behind.got.Header.Get("X-VPNDetection-VPN"), behind.got.Header.Get("X-VPNDetection-Error"); vpn != "1" || failure != "database" {
		t.Errorf("without Tor IP, the VPN is %q and the error %q", vpn, failure)
	}
	if _, set := behind.got.Header[http.CanonicalHeaderKey("X-VPNDetection-Tor")]; set {
		t.Error("without Tor IP, X-VPNDetection-Tor is set")
	}
	if rw := visit(strict, "185.65.134.1:1", nil); rw.Code != http.StatusForbidden {
		t.Errorf("without Tor IP, the rule on VPNs answered %d", rw.Code)
	}
}

func TestNobodyIsRefusedOverALostRelayOrBotFile(t *testing.T) {
	for lost, from := range map[string]string{"relay_ip_v1.mmdb": "172.225.46.65:1", "bot_ip_v1.mmdb": "66.249.66.1:1"} {
		folder := t.TempDir()
		for _, name := range []string{"hosting_ip_v1.mmdb", "vpn_ip_v1.mmdb", "relay_ip_v1.mmdb", "bot_ip_v1.mmdb"} {
			put(t, folder, name, name, time.Now())
		}
		handler, _ := build(t, func(c *Config) { c.Databases, c.Block = folder, []string{"hosting"} })
		vpns, _ := build(t, func(c *Config) { c.Databases, c.Block = folder, []string{"vpn"} })
		if rw := visit(handler, "8.8.8.8:1", nil); rw.Code != http.StatusForbidden {
			t.Errorf("with every file there, a server answered %d", rw.Code)
		}
		if err := os.Remove(filepath.Join(folder, lost)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(checkEvery + 100*time.Millisecond)
		if rw := visit(handler, from, nil); rw.Code != http.StatusOK {
			t.Errorf("without %s, %s answered %d", lost, from, rw.Code)
		}
		if rw := visit(vpns, "185.65.134.1:1", nil); rw.Code != http.StatusForbidden {
			t.Errorf("without %s, a VPN answered %d", lost, rw.Code)
		}
	}
}

func TestLogRefusesNobody(t *testing.T) {
	a := newAPI(t, paid)
	a.status = 429
	handler, behind := build(t, withAPI(a, func(c *Config) { c.Action, c.FailClosed, c.Block = "log", true, []string{"vpn"} }))
	if rw := visit(handler, "185.65.134.1:1", nil); rw.Code != http.StatusOK || behind.got.Header.Get("X-VPNDetection-Error") != "quota_exceeded" {
		t.Errorf("a failed lookup answered %d under log", rw.Code)
	}
}

func TestATrustedProxysOwnRequestIsNotChecked(t *testing.T) {
	a := newAPI(t, paid)
	handler, _ := build(t, withAPI(a, func(c *Config) { c.Block, c.TrustedProxies = []string{"hosting"}, []string{"173.245.48.0/20"} }))
	for _, forwarded := range []string{"", "unknown"} {
		rw := visit(handler, "173.245.48.9:1", map[string]string{"X-Forwarded-For": forwarded})
		if rw.Code != http.StatusOK || a.count() != 0 {
			t.Errorf("with %q the proxy's own request answered %d after %d lookups", forwarded, rw.Code, a.count())
		}
	}
	if rw := visit(handler, "173.245.48.9:1", map[string]string{"X-Forwarded-For": "185.65.134.1"}); rw.Code != http.StatusForbidden {
		t.Errorf("a visitor through it answered %d", rw.Code)
	}
	for _, forwarded := range []string{"173.245.48.7", "unknown, 173.245.48.8"} {
		if rw := visit(handler, "173.245.48.9:1", map[string]string{"X-Forwarded-For": forwarded}); rw.Code != http.StatusForbidden {
			t.Errorf("a visitor on the proxy's own network, %q, answered %d", forwarded, rw.Code)
		}
	}
}

func TestAPrivateProxyThatNamesNobodyIsLoggedOnce(t *testing.T) {
	a := newAPI(t, paid)
	config := CreateConfig()
	withAPI(a, func(c *Config) { c.TrustedProxies = []string{"10.0.0.0/8"} })(config)
	handler, err := New(context.Background(), &site{}, config, "private")
	if err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"10.0.0.1:1", "10.0.0.2:1", "10.0.0.3:1"} {
		if rw := visit(handler, from, nil); rw.Code != http.StatusOK || a.count() != 0 {
			t.Errorf("%s answered %d after %d lookups", from, rw.Code, a.count())
		}
	}
	warned.mu.Lock()
	defer warned.mu.Unlock()
	said := 0
	for about := range warned.seen {
		if about == "private own" || strings.HasPrefix(about, "private a request from") {
			said++
		}
	}
	if said != 1 {
		t.Errorf("said %d times that a proxy names no visitor", said)
	}
}

func TestACloudflareWorkerIsNoProxy(t *testing.T) {
	proxies, err := parseRanges("trustedProxies", []string{"2a06:98c0::/29", "173.245.48.0/20"})
	if err != nil {
		t.Fatal(err)
	}
	const worker = "2a06:98c0:3600::103"
	for _, tt := range [][2]string{{"173.245.48.9:1", worker}, {"173.245.48.9:1", "8.8.8.8, " + worker}, {"[" + worker + "]:1", "8.8.8.8"}} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tt[0]
		req.Header.Set("X-Forwarded-For", tt[1])
		if got, isOwn := visitor(req, proxies); got.String() != worker || isOwn {
			t.Errorf("%s with %q is %s, own %t", tt[0], tt[1], got, isOwn)
		}
	}
}

func TestASampleReplacesNothing(t *testing.T) {
	d := &databases{had: map[string]string{"vpn_ip": "vpn.mmdb"}, files: map[string]*databaseFile{
		"a": {base: "vpn_ip_extended", db: &mmdb{kind: "internetdata vpn_ip_extended_v1.sample.mmdb"}},
	}}
	d.settle()
	if d.lost != "vpn_ip" {
		t.Errorf("lost is %q", d.lost)
	}
}

func TestADatabaseTakenAwayForAFullerOne(t *testing.T) {
	folder := t.TempDir()
	put(t, folder, "vpn_ip_v1.mmdb", "vpn.mmdb", time.Now())
	handler, behind := build(t, func(c *Config) { c.Databases, c.FailClosed = folder, true })
	visit(handler, "171.25.193.25:1", nil)
	put(t, folder, "vpn_ip_extended_v1.mmdb", "extended.mmdb", time.Now())
	if err := os.Remove(filepath.Join(folder, "vpn.mmdb")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(checkEvery + 100*time.Millisecond)
	if rw := visit(handler, "8.8.8.8:1", nil); rw.Code != http.StatusOK || behind.got.Header.Get("X-VPNDetection-Error") != "" {
		t.Errorf("answered %d, error %q", rw.Code, behind.got.Header.Get("X-VPNDetection-Error"))
	}
}

func TestTwoFilesThatAnswerTheSame(t *testing.T) {
	folder := t.TempDir()
	put(t, folder, "vpn_ip_v1.mmdb", "a.mmdb", time.Now())
	put(t, folder, "vpn_ip_extended_v1.mmdb", "b.mmdb", time.Now())
	put(t, folder, "dcproxy_ip_30d_v1.mmdb", "c.mmdb", time.Now())
	put(t, folder, "dcproxy_ip_1d_v1.mmdb", "d.mmdb", time.Now())
	d, err := openDatabases(folder, 10, newLogger("test"))
	if err != nil {
		t.Fatal(err)
	}
	// Each second file holds none of the first's addresses, as a sample beside the whole database wouldn't.
	if found, err := d.lookup("185.65.134.1"); err != nil || !found.flags["vpn"] || found.vpnProvider != "mullvad" {
		t.Errorf("a VPN in the first file alone: %v, %v", found, err)
	}
	if found, err := d.lookup("45.33.32.158"); err != nil || !found.flags["dcproxy"] {
		t.Errorf("a proxy in the first file alone: %v, %v", found, err)
	}
}

func TestADatabaseUnderEitherBrandsName(t *testing.T) {
	for kind, want := range map[string]string{
		"internetdata tor_ip_v1.mmdb":               "tor_ip",
		"vpndetection vpn_ip_extended_v1.mmdb":      "vpn_ip_extended",
		"internetdata dcproxy_ip_7d_v1.sample.mmdb": "dcproxy_ip",
		"GeoLite2-Country":                          "",
	} {
		if got := datasetOf(kind); got != want {
			t.Errorf("%s is %q, want %q", kind, got, want)
		}
	}
}

func TestMMDBThatIsDamaged(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "vpn_ip_v1.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	for cut := 0; cut < len(raw); cut += 13 {
		damaged := append([]byte{}, raw...)
		damaged[cut] ^= 0xff
		path := filepath.Join(t.TempDir(), "a.mmdb")
		for _, content := range [][]byte{damaged, raw[:cut], raw[cut:]} {
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			if db, err := openMMDB(path); err == nil {
				_, _ = db.lookup(parseIP("185.65.134.1"))
				_, _ = db.lookup(parseIP("2a03:1b20::1"))
				_ = db.file.Close()
			}
		}
	}
}

func TestALookupThatPanicsLeavesNoOneWaiting(t *testing.T) {
	c := newCache(10, time.Hour)
	started := make(chan struct{})
	release := make(chan struct{})
	go func() {
		defer func() { _ = recover() }()
		_, _ = c.get("8.8.8.8", func() (*record, error) {
			close(started)
			<-release
			panic("a lookup's own fault")
		})
	}()
	<-started
	waited := make(chan error)
	go func() {
		_, err := c.get("8.8.8.8", func() (*record, error) { return &record{}, nil })
		waited <- err
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)
	select {
	case err := <-waited:
		if err == nil {
			t.Error("the one that waited got an answer no lookup gave")
		}
	case <-time.After(5 * time.Second):
		t.Error("the one that waited still waits")
	}
}

func TestEveryRouterSharesOneCache(t *testing.T) {
	a := newAPI(t, paid)
	for _, change := range []func(*Config){nil, func(c *Config) { c.Block = []string{"tor"} }, func(c *Config) { c.Action = "log" }} {
		handler, _ := build(t, withAPI(a, change))
		visit(handler, "185.65.134.1:1", nil)
	}
	if a.count() != 1 {
		t.Errorf("three middlewares of one key asked %d times", a.count())
	}
	handler, _ := build(t, withAPI(a, func(c *Config) { c.CacheTTL = 60 }))
	visit(handler, "185.65.134.1:1", nil)
	if a.count() != 2 {
		t.Errorf("one of other settings shares their answers")
	}
}

func TestTheCacheSharesOneLookup(t *testing.T) {
	a := newAPI(t, paid)
	a.delay = 50 * time.Millisecond
	handler, _ := build(t, withAPI(a, func(c *Config) { c.CacheSize = 2 }))
	var all sync.WaitGroup
	for i := 0; i < 20; i++ {
		all.Add(1)
		go func() {
			defer all.Done()
			visit(handler, "185.65.134.1:1", nil)
		}()
	}
	all.Wait()
	if a.count() != 1 {
		t.Errorf("20 requests at once took %d lookups", a.count())
	}
	for _, from := range []string{"185.65.134.2:1", "185.65.134.3:1", "185.65.134.1:1"} {
		visit(handler, from, nil)
	}
	if a.count() != 4 {
		t.Errorf("%d lookups, want 4: the oldest address makes room", a.count())
	}
}

// A path is read in the interpreter, where one made to be slow is the dearest thing a visitor can send.
func TestACraftedPathIsReadQuickly(t *testing.T) {
	for _, run := range []string{"%c0%ff%00%e9%25", "%25u00c0%ff%c0", "%c2%ad", "%25c0%ff%e9", "%e9", "%D0%B0"} {
		for _, times := range []int{40, 200, 1000, 100000} {
			target, err := url.Parse("http://example.com/health/%20" + strings.Repeat(run, times))
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			evasive(target)
			if took := time.Since(start); took > 500*time.Millisecond {
				t.Errorf("%s %d times took %s", run, times, took)
			} else if took > 20*time.Millisecond {
				t.Logf("%s %d times took %s", run, times, took)
			}
		}
	}
}
