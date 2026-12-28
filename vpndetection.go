// Package vpndetection is a Traefik middleware that asks VPNDetection what each visitor is behind (a VPN, Tor, a proxy, a
// privacy relay, a server), tells the service behind Traefik, and can refuse the ones you name.
//
// Traefik interprets a plugin's source with Yaegi, so this package uses the standard library alone.
package vpndetection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const userAgent = "vpndetection-traefik/1.0.2"

// Config is the plugin's settings, as the README's Settings describes them.
type Config struct {
	APIKey         string   `json:"apiKey,omitempty"`
	BaseURL        string   `json:"baseUrl,omitempty"`
	Databases      string   `json:"databases,omitempty"`
	Block          []string `json:"block,omitempty"`
	Action         string   `json:"action,omitempty"`
	TrustedProxies []string `json:"trustedProxies,omitempty"`
	AllowIPs       []string `json:"allowIps,omitempty"`
	AllowPaths     []string `json:"allowPaths,omitempty"`
	BlockMessage   string   `json:"blockMessage,omitempty"`
	FailClosed     bool     `json:"failClosed,omitempty"`
	Forward        bool     `json:"forward,omitempty"`
	TimeoutMs      int      `json:"timeoutMs,omitempty"`
	CacheTTL       int      `json:"cacheTtl,omitempty"`
	CacheSize      int      `json:"cacheSize,omitempty"`
}

// CreateConfig is the settings before yours: every visitor looked up, no one refused.
func CreateConfig() *Config {
	return &Config{
		BaseURL:   "https://api.vpndetection.io",
		Action:    "block",
		Forward:   true,
		TimeoutMs: 2500,
		CacheTTL:  3600,
		CacheSize: 10000,
	}
}

// source answers what is known of an address. An error beside a record is a part of it that couldn't be read.
type source interface {
	lookup(ip string) (*record, error)
}

type middleware struct {
	next       http.Handler
	name       string
	source     source
	rules      *rules
	proxies    []*net.IPNet
	allowIPs   []*net.IPNet
	allowPaths []string
	message    string
	log        bool
	failClosed bool
	forward    bool
	logger     *logger
}

// New makes the middleware. A setting that is wrong stops Traefik from using it, with the setting's name in the error.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config.TimeoutMs < 1 || config.CacheTTL < 0 || config.CacheSize < 1 {
		return nil, errors.New("vpndetection: timeoutMs and cacheSize are whole numbers from 1, and cacheTtl from 0")
	}
	rules, err := newRules(config)
	if err != nil {
		return nil, err
	}
	m := &middleware{
		next:       next,
		name:       name,
		rules:      rules,
		allowPaths: trimmed(config.AllowPaths),
		message:    config.BlockMessage,
		failClosed: config.FailClosed,
		forward:    config.Forward,
		logger:     newLogger(name),
	}
	switch strings.ToLower(config.Action) {
	case "", "block":
	case "log":
		m.log = true
	default:
		return nil, errors.New(`vpndetection: action is "` + config.Action + `", not block or log`)
	}
	if m.proxies, err = parseRanges("trustedProxies", config.TrustedProxies); err != nil {
		return nil, err
	}
	if m.allowIPs, err = parseRanges("allowIps", config.AllowIPs); err != nil {
		return nil, err
	}
	if m.source, err = newSource(config, m.logger); err != nil {
		return nil, err
	}
	return m, nil
}

func newSource(config *Config, logger *logger) (source, error) {
	key := strings.TrimSpace(config.APIKey)
	switch {
	case config.Databases != "" && key != "":
		return nil, errors.New("vpndetection: apiKey and databases are both set: set one of them")
	case config.Databases != "":
		return sources.of(fmt.Sprintf("%q %d", config.Databases, config.CacheSize), func() (source, error) {
			// Not returned as it comes: Yaegi loses the error where both results pass through at once.
			files, err := openDatabases(config.Databases, config.CacheSize, logger)
			if err != nil {
				return nil, err
			}
			return files, nil
		})
	case key == "":
		return nil, errors.New("vpndetection: set apiKey, or databases to a folder of VPNDetection's MMDB files")
	}
	for _, letter := range key {
		// A key copied out of a document can bring a curly quote or an invisible space along.
		if letter <= ' ' || letter > '~' {
			return nil, errors.New("vpndetection: apiKey holds a character no key has: copy it again from the console")
		}
	}
	settings := fmt.Sprintf("%q %q %d %d %d", key, config.BaseURL, config.TimeoutMs, config.CacheTTL, config.CacheSize)
	return sources.of(settings, func() (source, error) {
		return newClient(key, config.BaseURL, time.Duration(config.TimeoutMs)*time.Millisecond,
			time.Duration(config.CacheTTL)*time.Second, config.CacheSize), nil
	})
}

// sources is what middlewares of the same settings share, their answers above all. Traefik makes one middleware for
// each router that names it, and all of them again whenever its configuration changes.
var sources = &shared{made: map[string]source{}}

// maxShared is far past the settings one Traefik has at a time, for one whose configuration never settles.
const maxShared = 50

type shared struct {
	mu   sync.Mutex
	made map[string]source
}

func (s *shared) of(settings string, build func() (source, error)) (source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if have, ok := s.made[settings]; ok {
		return have, nil
	}
	built, err := build()
	if err != nil {
		return nil, err
	}
	if len(s.made) >= maxShared {
		s.made = map[string]source{}
	}
	s.made[settings] = built
	return built, nil
}

func (m *middleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	dropRecord(req.Header)
	ip, isOwn := visitor(req, m.proxies)
	if ip == nil || m.allowed(ip, req) {
		m.next.ServeHTTP(rw, req)
		return
	}
	// A trusted proxy's own address is no visitor's: its health checks come from it. An address of its network that it names
	// itself is a visitor's: what a CDN's customers run there calls from it.
	if isOwn {
		// Said of one address for all of them: on a private network each pod and probe can come from another.
		m.logger.warnOnce("own", "a request from "+ip.String()+", one of trustedProxies, names no visitor in X-Forwarded-For, so it "+
			"isn't checked: where that's no health check, name the proxy in the entry point's forwardedHeaders.trustedIPs too")
		m.next.ServeHTTP(rw, req)
		return
	}
	// Nor is a private one: a health check's, or that of a proxy trustedProxies doesn't name.
	if !isPublic(ip) {
		m.next.ServeHTTP(rw, req)
		return
	}
	found, err := m.source.lookup(ip.String())
	if err != nil {
		m.logger.failure(err)
		if m.failClosed && !m.log {
			m.refuse(rw, req, ip.String(), []string{"unavailable"})
			return
		}
		if m.forward {
			req.Header.Set("X-VPNDetection-Error", errorKind(err))
		}
		if found == nil {
			m.next.ServeHTTP(rw, req)
			return
		}
	}
	if err == nil {
		m.rules.warn(found, m.logger)
	}
	matched := m.rules.judge(found)
	if len(matched) > 0 {
		m.logger.match(m.log, ip.String(), matched, req.URL.Path)
		if !m.log {
			m.refuse(rw, req, ip.String(), matched)
			return
		}
	}
	if m.forward {
		found.setHeaders(req.Header, matched)
	}
	m.next.ServeHTTP(rw, req)
}

func (m *middleware) allowed(ip net.IP, req *http.Request) bool {
	for _, prefix := range m.allowPaths {
		if strings.HasPrefix(req.URL.Path, prefix) {
			return !evasive(req.URL) || inRanges(ip, m.allowIPs)
		}
	}
	return inRanges(ip, m.allowIPs)
}

// dots is a step up or in place, with either slash, with the semicolon a Java server ends a part of a path at, and with
// the marks a path itself ends at. A NUL stands here for any control character, space or DEL: nothing to one server and the
// end of the path to another, so it may stand between any two characters and after the last.
var dots = regexp.MustCompile("(?:^|[/\\\\])\x00?\\.\x00?\\.?\x00?(?:[/\\\\;?#\x00]|$)")

var escape = regexp.MustCompile("(?i)%\x00?([0-9a-f])\x00?([0-9a-f])")

// lookAlikes are the characters that NFKC or Windows folds to ASCII, beside the full-width ones.
var lookAlikes = map[rune]string{
	'\u2024': ".", '\u2025': "..", '\ufe30': "..", '\ufe52': ".",
	'\u2044': "/", '\u2215': "/", '\u2216': "\\", '\ufe68': "\\", '\u00a5': "\\", '\u20a9': "\\",
	'\u037e': ";", '\ufe54': ";", '\ufe56': "?", '\ufe5f': "#", '\ufe6a': "%",
}

var wideEscape = regexp.MustCompile("(?i)%\x00?u(?:\x00?[0-9a-f]){4}")

// blanks are control characters, spaces and DEL. A pattern and no strings.Map, which would lose a byte that is no letter.
var blanks = regexp.MustCompile("[\x00- \x7f]+")

// evasive is whether a server can read a path as leading elsewhere: /webhooks/..%2Fadmin is /admin to many, and so is
// /webhooks/%252e%252e/admin where an app behind another proxy decodes it once more.
func evasive(url *url.URL) bool {
	if strings.Contains(url.Path, "\\") || strings.Contains(strings.ToLower(url.EscapedPath()), "%2f") {
		return true
	}
	paths := []string{url.Path}
	for round := 0; round < 4; round++ {
		next := []string{}
		for _, blanked := range paths {
			path := blanks.ReplaceAllString(blanked, "\x00")
			reads := []string{path}
			// One server folds what the next takes as it stands, so both readings go on.
			if folded := fold(path); folded != path {
				reads = append(reads, folded)
			}
			for _, read := range reads {
				if dots.MatchString(read) {
					return true
				}
				decoded := escape.ReplaceAllStringFunc(read, func(found string) string {
					code, _ := strconv.ParseUint(strings.ReplaceAll(found[1:], "\x00", ""), 16, 8)
					return string([]byte{byte(code)})
				})
				if decoded != path && !contains(next, decoded) {
					next = append(next, decoded)
				}
			}
		}
		if len(next) == 0 {
			return false
		}
		paths = next
	}
	return true
}

// fold is a path with every odd spelling of an ASCII character that some server still reads as one put as that character:
// %u002e, a look-alike such as the full-width dot, or UTF-8 longer than it has to be, such as %c0%ae.
func fold(path string) string {
	if strings.Contains(strings.ToLower(path), "u") {
		path = wideEscape.ReplaceAllStringFunc(path, func(found string) string {
			hex := strings.ReplaceAll(found, "\x00", "")
			code, _ := strconv.ParseUint(hex[2:], 16, 16)
			return string(rune(code))
		})
	}
	if len(path) == len(strings.Map(ascii, path)) {
		return path
	}
	var text strings.Builder
	for i := 0; i < len(path); {
		if path[i] < 0x80 {
			text.WriteByte(path[i])
			i++
			continue
		}
		if short, width := overlong(path[i:]); width > 0 {
			text.WriteByte(short)
			i += width
			continue
		}
		letter, width := utf8.DecodeRuneInString(path[i:])
		if same, ok := lookAlikes[letter]; ok {
			text.WriteString(same)
		} else if letter >= 0xff01 && letter <= 0xff5e {
			text.WriteByte(byte(letter - 0xff01 + '!'))
		} else {
			text.WriteString(path[i : i+width])
		}
		i += width
	}
	return text.String()
}

func ascii(letter rune) rune {
	if letter < 0x80 {
		return letter
	}
	return -1
}

// overlong is the ASCII character that a path opens with in more bytes of UTF-8 than it takes, and how many bytes that is, or
// 0. It is read as a server does that checks neither the length nor that the later bytes are later bytes, so %e0%40%ae is a
// dot too. A NUL in between counts as a byte first, and as nothing after.
func overlong(path string) (byte, int) {
	more := map[byte]int{0xc0: 1, 0xc1: 1, 0xe0: 2, 0xf0: 3, 0xf8: 4, 0xfc: 5}[path[0]]
	if more == 0 {
		return 0, 0
	}
	for _, skip := range []bool{false, true} {
		code, found, i := int(path[0]&1), 0, 1
		for ; i < len(path) && found < more && code < 0x80; i++ {
			if path[i] == 0 && (skip || found == more-1) {
				continue
			}
			code = code<<6 | int(path[i]&0x3f)
			found++
		}
		if found == more && code < 0x80 {
			return byte(code), i
		}
	}
	return 0, 0
}

func (m *middleware) refuse(rw http.ResponseWriter, req *http.Request, ip string, signals []string) {
	rw.Header().Set("Cache-Control", "no-store")
	if !strings.Contains(req.Header.Get("Accept"), "text/html") {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(`{"error":"access denied"}`))
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(http.StatusForbidden)
	message := m.message
	// Your sentence is for people your rules refuse. One nobody could look up may be on no VPN at all.
	if message == "" || contains(signals, "unavailable") {
		message = reason(signals)
	}
	_, _ = rw.Write([]byte(refusalPage(message, ip)))
}

// logger writes to Traefik's own output, which is all a plugin can write to.
type logger struct {
	name string
}

// Kept for every middleware together, since Traefik makes them again and again (sources).
var (
	warned = newOnceEach(time.Hour)
	failed = newOnceEach(time.Minute)
)

func newLogger(name string) *logger {
	return &logger{name: name}
}

func (l *logger) write(message string) {
	_, _ = os.Stdout.WriteString("[vpndetection] " + l.name + ": " + message + "\n")
}

// warn says each message once an hour, since a misconfiguration is the same on every request.
func (l *logger) warn(message string) {
	l.warnOnce(message, message)
}

// warnOnce says one of the messages about the same thing an hour, where each names something else.
func (l *logger) warnOnce(about, message string) {
	if warned.first(l.name + " " + about) {
		l.write(message)
	}
}

// failure says why lookups fail, at most once a minute for each reason.
func (l *logger) failure(err error) {
	if failed.first(l.name + " " + errorKind(err)) {
		l.write("a lookup failed (" + errorKind(err) + "): " + err.Error())
	}
}

func (l *logger) match(only bool, ip string, signals []string, path string) {
	action := "block"
	if only {
		action = "log"
	}
	line, err := json.Marshal(map[string]interface{}{"vpndetection": action, "ip": ip, "signals": signals, "path": path})
	if err == nil {
		_, _ = os.Stdout.WriteString(string(line) + "\n")
	}
}
