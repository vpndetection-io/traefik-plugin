package vpndetection

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// maxAnswer is far past any answer's size.
	maxAnswer = 4 << 20
	// After restAfter lookups in a row that found no API to answer, whoever they were for, they stop for restFor, so an
	// outage holds up a few visitors and not every one.
	restAfter = 3
	restFor   = 30 * time.Second
)

// client looks addresses up with the VPNDetection API, one request at a time for each address.
type client struct {
	key     string
	base    string
	http    *http.Client
	answers *cache

	mu       sync.Mutex
	failures int
	until    time.Time
	last     error
}

func newClient(key, base string, timeout, ttl time.Duration, size int) *client {
	return &client{
		key:     key,
		base:    strings.TrimRight(base, "/"),
		http:    &http.Client{Timeout: timeout},
		answers: newCache(size, ttl),
	}
}

func (c *client) lookup(ip string) (*record, error) {
	return c.answers.get(ip, func() (*record, error) {
		if err := c.resting(); err != nil {
			return nil, err
		}
		found, err := c.ask(ip)
		c.count(err)
		return found, err
	})
}

// resting is the last failure while lookups rest, and nil while they don't.
func (c *client) resting() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.until) {
		return c.last
	}
	return nil
}

func (c *client) count(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kind := ""
	if err != nil {
		kind = errorKind(err)
	}
	if kind != "network" && kind != "server_error" {
		c.failures = 0
		return
	}
	c.failures++
	c.last = err
	if c.failures >= restAfter {
		c.until = time.Now().Add(restFor)
	}
}

func (c *client) ask(ip string) (*record, error) {
	req, err := http.NewRequest(http.MethodGet, c.base+"/"+url.PathEscape(ip), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	res, err := c.http.Do(req)
	if err != nil {
		return nil, &lookupError{kind: "network", message: "the API didn't answer: " + strings.TrimSpace(reasonOf(err))}
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return nil, &lookupError{kind: "network", message: "the answer was cut off"}
	}
	if res.StatusCode != http.StatusOK {
		return nil, refused(res)
	}
	return readAnswer(body)
}

// refused says what the API's status means. A 429 with no Retry-After is a used-up quota, which waiting a moment
// doesn't help.
func refused(res *http.Response) error {
	switch {
	case res.StatusCode == http.StatusUnauthorized:
		return &lookupError{kind: "unauthorized", message: "the API doesn't know this key"}
	case res.StatusCode == http.StatusForbidden:
		return &lookupError{kind: "forbidden", message: "the key isn't allowed to look addresses up"}
	case res.StatusCode == http.StatusTooManyRequests && res.Header.Get("Retry-After") == "":
		return &lookupError{kind: "quota_exceeded", message: "your organization's quota is used up"}
	case res.StatusCode == http.StatusTooManyRequests:
		return &lookupError{kind: "rate_limited", message: "too many lookups at once"}
	}
	return &lookupError{kind: "server_error", message: "the API answered " + res.Status}
}

// answer is the API's answer, as far as the plugin reads it.
type answer struct {
	IP         string `json:"ip"`
	IsVPN      *bool  `json:"is_vpn"`
	IsTor      *bool  `json:"is_tor"`
	IsPubproxy *bool  `json:"is_pubproxy"`
	IsResproxy *bool  `json:"is_resproxy"`
	IsMobproxy *bool  `json:"is_mobproxy"`
	IsDcproxy  *bool  `json:"is_dcproxy"`
	IsIspproxy *bool  `json:"is_ispproxy"`
	IsHosting  *bool  `json:"is_hosting"`
	IsRelay    *bool  `json:"is_relay"`
	IsSMTP     *bool  `json:"is_smtp"`
	VPN        struct {
		Provider string `json:"provider"`
	} `json:"vpn"`
	Bot *struct {
		Verified bool `json:"verified"`
	} `json:"bot"`
}

func readAnswer(body []byte) (*record, error) {
	var a answer
	// Every plan's answer has is_tor.
	if err := json.Unmarshal(body, &a); err != nil || a.IP == "" || a.IsTor == nil {
		return nil, &lookupError{kind: "server_error", message: "the answer isn't one the plugin can read"}
	}
	r := &record{
		flags:       map[string]bool{},
		vpnProvider: a.VPN.Provider,
		verifiedBot: a.Bot != nil && a.Bot.Verified,
		hasBots:     a.Bot != nil,
	}
	for signal, flag := range map[string]*bool{
		"vpn": a.IsVPN, "tor": a.IsTor, "pubproxy": a.IsPubproxy, "resproxy": a.IsResproxy, "mobproxy": a.IsMobproxy,
		"dcproxy": a.IsDcproxy, "ispproxy": a.IsIspproxy, "hosting": a.IsHosting, "relay": a.IsRelay, "smtp": a.IsSMTP,
	} {
		if flag != nil {
			r.flags[signal] = *flag
		}
	}
	return r, nil
}

// lookupError is a lookup that failed, its kind a word a header or a log line can carry.
type lookupError struct {
	kind    string
	message string
}

func (e *lookupError) Error() string {
	return e.message
}

// errorKind asks for the type itself, since errors.As panics on a type that Yaegi interprets.
func errorKind(err error) string {
	if failed, ok := err.(*lookupError); ok {
		return failed.kind
	}
	return "unavailable"
}

// reasonOf is a request's failure without the address it was for, which Go's own message opens with.
func reasonOf(err error) string {
	if failed, ok := err.(*url.Error); ok {
		return failed.Err.Error()
	}
	return err.Error()
}
