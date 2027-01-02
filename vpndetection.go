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
	"unicode/utf16"
	"unicode/utf8"
)

const userAgent = "vpndetection-traefik/1.0.10"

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
	if inRanges(ip, m.allowIPs) {
		return true
	}
	for _, prefix := range m.allowPaths {
		if !strings.HasPrefix(req.URL.Path, prefix) {
			continue
		}
		// Some servers route by a header instead of the request path.
		for name := range req.Header {
			switch strings.Map(dashed, strings.ToLower(name)) {
			case "x-original-url", "x-rewrite-url", "x-script-name", "script-name", "path-info":
				return false
			}
		}
		if evasive(req.URL) {
			return false
		}
		// A prefix that ends inside a part of a path leaves that part to be judged with what follows. Where it's no match,
		// another prefix may still cover the path.
		start := len(lastCut.FindString(prefix))
		if start == len(prefix) {
			return true
		}
		// What follows is judged alone as well: to a server that puts a folder in the place of /assets, ../admin is all of it.
		if !leadsOut(req.URL.Path[len(prefix):], false) && !leadsOut(req.URL.Path[start:], true) {
			return true
		}
	}
	return false
}

// The patterns below read a path with each byte as a character of its own, as latin1 gives it.

// lastCut is a prefix up to its last slash, written out or escaped.
var lastCut = regexp.MustCompile(`(?is)^.*(?:[/\\]|%2f|%5c)`)

// firstDot is a step in place that opens a text: only there can it finish a dot that the prefix began.
var firstDot = regexp.MustCompile(`^\x00*\.\x00*(?:[/\\;?#]|$)`)

// A NUL ends the path for some servers, behind that same dot or behind the two dots that end a name, with or without what one
// may drop in between: a space, a control character or a stray byte. cutDot and cutName find it in the path as it came, and
// cutDotEscaped and cutNameEscaped in a later reading, where a bare NUL can stand for a space. Each part may be encoded more
// often than the next.
const (
	oneDot     = `(?:\.|%(?:25)*(?:2e|u002e))`
	droppable  = `(?:[\x{00}-\x{20}\x{7f}-\x{ff}]|%(?:25)*(?:[01][0-9a-f]|20|7f|[89a-f][0-9a-f]|u[0-9a-f]{4}))*`
	laterByte  = `(?:\x{80}|%(?:25)*80)`
	escapedNul = `%(?:25)*(?:00|u[0-9a-f]{2}00)|(?:\x{c0}|%(?:25)*c0)` + laterByte + `|(?:\x{e0}|%(?:25)*e0)` + laterByte + `{2}|(?:\x{f0}|%(?:25)*f0)` +
		laterByte + `{3}|(?:\x{f8}|%(?:25)*f8)` + laterByte + `{4}|(?:\x{fc}|%(?:25)*fc)` + laterByte + `{5}`
)

var (
	cutDot         = regexp.MustCompile(`(?i)^` + oneDot + droppable + `(?:\x00|` + escapedNul + `)`)
	cutDotEscaped  = regexp.MustCompile(`(?i)^` + oneDot + droppable + `(?:` + escapedNul + `)`)
	cutName        = regexp.MustCompile(`(?i)[^./\\]` + oneDot + `{2}` + droppable + `(?:\x00|` + escapedNul + `)`)
	cutNameEscaped = regexp.MustCompile(`(?i)[^./\\]` + oneDot + `{2}` + droppable + `(?:` + escapedNul + `)`)
)

// dots is a step up or in place, with either slash, with the semicolon a Java server ends a part of a path at, and with
// the marks a path itself ends at. A NUL stands here for any control character, space, DEL or stray byte: nothing to one
// server and the end of the path to another, so any number may stand between two characters and after the last. After a lone
// dot it is no end, since ". Notes.txt" steps nowhere. A name that ends in two dots counts too: a server that puts a folder in
// the place of /assets opens the one above it for /assets../admin.
var dots = regexp.MustCompile(`(?:^|[/\\])\x00*\.\x00*(?:\.\x00*(?:[/\\;?#\x00]|$)|[/\\;?#]|$)|` +
	`[^./\\\x00]\x00*\.\x00*\.\x00*(?:[/\\;?#]|$)`)

var escape = regexp.MustCompile(`(?i)%\x00*([0-9a-f])\x00*([0-9a-f])`)

// stepUp is a step up alone, for a text read more loosely: \xc9./x with its stray byte out is no step in place, nor is
// 50%if./b, where %if is a slash to a decoder that counts on past F.
var stepUp = regexp.MustCompile(`(?:^|[/\\])\x00*\.\x00*\.\x00*(?:[/\\;?#\x00]|$)|` +
	`[^./\\\x00]\x00*\.\x00*\.\x00*(?:[/\\;?#]|$)`)

// wideEscapes are %u002e, several together, since a character past U+FFFF is written as two.
var wideEscapes = regexp.MustCompile(`(?i)(?:%\x00*u(?:\x00*[0-9a-f]){4})+`)

// looseEscape is %c0%qf, as an old decoder reads it that counts on past F.
var looseEscape = regexp.MustCompile(`(?i)%\x00*([0-9a-z])\x00*([0-9a-z])`)

// letter is a character of UTF-8 past ASCII, with an N between its bytes.
const letter = `[\x{c2}-\x{df}]N[\x{80}-\x{bf}]|\x{e0}N[\x{a0}-\x{bf}]N[\x{80}-\x{bf}]|\x{ed}N[\x{80}-\x{9f}]N[\x{80}-\x{bf}]|` +
	`[\x{e1}-\x{ec}\x{ee}\x{ef}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]|\x{f0}N[\x{90}-\x{bf}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]|` +
	`[\x{f1}-\x{f3}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]|\x{f4}N[\x{80}-\x{8f}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]`

// letters are those characters, in bytes that a NUL can stand between.
var letters = regexp.MustCompile(strings.ReplaceAll(letter, "N", `\x00*`))

// strays are those characters written whole, and each byte that is part of none.
var strays = regexp.MustCompile(strings.ReplaceAll(letter, "N", "") + `|[\x{80}-\x{ff}]`)

// What a stray byte is marked as, by its kind: a first byte of a character, a later one, half of a character past U+FFFF,
// a retired five- or six-byte lead, a byte that never started a character, and a lead above the Unicode limit.
const (
	firstMark   = "\u0100"
	laterMark   = "\u0101"
	halfMark    = "\u0102"
	oldMark     = "\u0103"
	wasteMark   = "\u0104"
	tooHighMark = "\u0105"
)

// cutStep is a step up with a stray byte behind it, which a server may read the path no further than. The kinds are told
// apart since .\x80.\xe9 may lose the one between its dots and end at the other.
var cutStep = regexp.MustCompile(`(^|[/\\])([\x00\x{100}-\x{105}]*)\.([\x00\x{100}-\x{105}]*)\.\x00*([\x{100}-\x{105}])`)

var marks = strings.NewReplacer(firstMark, "", laterMark, "", halfMark, "", oldMark, "", wasteMark, "", tooHighMark, "")

// overlong is ASCII in more bytes of UTF-8 than it takes, %c0%ae, as a server reads it that checks neither the length nor
// that the later bytes are later bytes: %e0%40%ae is a dot too.
var overlong = overlongTo(`\x00*[\x00@\x{80}\x{c0}]`, `\x00*([\x00\x01@A\x{80}\x{81}\x{c0}\x{c1}])`, `[^\x00\x{102}]`)

// Some decoders check only the final byte.
var overlongLast = overlongTo(`\x00*[\x00@\x{80}\x{c0}]`, `\x00*([\x00\x01@A\x{80}\x{81}\x{c0}\x{c1}])`, `[\x{80}-\x{bf}]`)

// overlongAlone is that where every later byte is checked, so a stray %c0 or %e0%41 behind two dots is left for a server
// to end at.
var overlongAlone = overlongTo(`\x00*\x{80}`, `\x00*([\x{80}\x{81}])`, `[\x{80}-\x{bf}]`)

func overlongTo(none, high, last string) *regexp.Regexp {
	return regexp.MustCompile(strings.NewReplacer("NONE", none, "HIGH", high).Replace(
		`(?:([\x{c0}\x{c1}])|\x{e0}HIGH|\x{f0}NONEHIGH|\x{f8}NONENONEHIGH|\x{fc}NONENONENONEHIGH)[\x00\x{102}]*(` + last + `)`))
}

var blanks = regexp.MustCompile(`[\x00- \x7f]`)

var manyBlanks = regexp.MustCompile(`\x00{7,}`)

const sixBlanks = "\x00\x00\x00\x00\x00\x00"

// loneLeads are first bytes of a character with another's behind them, which a server may drop: %c0%c0%ae is a dot too.
var loneLeads = regexp.MustCompile(`(?:[\x{c0}-\x{ff}]\x00*)+([\x{c0}-\x{ff}])`)

// unused are the bytes that UTF-8 never had a use for, which one may drop too: %c0%ff%ae.
var unused = regexp.MustCompile(`[\x{f5}-\x{f7}\x{fe}\x{ff}]`)

// retired are those and the ones of its five and six byte forms, which it has no use for any more.
var retired = regexp.MustCompile(`[\x{f5}-\x{ff}]`)

// ordinary is a path with nothing to decode or to fold.
var ordinary = regexp.MustCompile(`^[!-$&-~]*$`)

const (
	rounds = 6
	// The longest path that is read, in bytes, unless it is plain ASCII with nothing to decode.
	longest = 4096
	// The most of a path's readings that is gone through together, in bytes: an interpreter takes some milliseconds over
	// a long one.
	work = 32768
)

// reading is a text as some server reads it, and the pattern of a step out in it.
type reading struct {
	text string
	step *regexp.Regexp
}

// evasive is whether a server can read a path as leading elsewhere: /webhooks/..%2Fadmin is /admin to many, and so is
// /webhooks/%252e%252e/admin where an app behind another proxy decodes it once more. A path with escapes that is too long or
// too tangled to read through counts as one that leads elsewhere.
func evasive(url *url.URL) bool {
	if strings.Contains(url.Path, "\\") || strings.Contains(strings.ToLower(url.EscapedPath()), "%2f") {
		return true
	}
	if ordinary.MatchString(url.Path) {
		return dots.MatchString(url.Path)
	}
	if len(url.Path) > longest {
		return true
	}
	if settled(url.Path) {
		return dots.MatchString(url.Path)
	}
	return readsOut(url.Path, false)
}

// leadsOut is whether some server finds a step out in a part of a path, and with opening, one that the prefix began.
func leadsOut(rest string, opening bool) bool {
	if ordinary.MatchString(rest) || settled(rest) {
		return dots.MatchString(rest)
	}
	if opening && cutDot.MatchString(latin1(rest)) {
		return true
	}
	return readsOut(rest, opening)
}

// readsOut decodes a path every way it can be read and looks for a step out, and with opening for a step in place at
// its start as well.
func readsOut(path string, opening bool) bool {
	if cutName.MatchString(latin1(path)) {
		return true
	}
	texts := []reading{{latin1(path), dots}}
	seen := map[string]bool{}
	done := 0
	for round := 0; round < rounds; round++ {
		next := []reading{}
		for _, from := range texts {
			text := manyBlanks.ReplaceAllString(from.text, sixBlanks)
			reads := readingsOf(text, from.step, work-done)
			for _, read := range reads {
				done += len(read.text)
			}
			if done > work {
				return true
			}
			for _, read := range reads {
				if read.step.MatchString(read.text) || cutNameEscaped.MatchString(read.text) ||
					(opening && (firstDot.MatchString(read.text) || cutDotEscaped.MatchString(read.text))) {
					return true
				}
				// Without a percent sign, no later round reads it any other way.
				if !strings.Contains(read.text, "%") {
					continue
				}
				for _, then := range []struct {
					digits *regexp.Regexp
					step   *regexp.Regexp
				}{{escape, read.step}, {looseEscape, stepUp}} {
					decoded := then.digits.ReplaceAllStringFunc(read.text, func(found string) string {
						written := strings.ReplaceAll(found[1:], "\x00", "")
						high, _ := strconv.ParseUint(written[:1], 36, 8)
						low, _ := strconv.ParseUint(written[1:], 36, 8)
						return asBytes([]uint16{uint16(high*16 + low)})
					})
					strict := then.step == dots
					if decoded == text || seen["1"+decoded] || (!strict && seen["2"+decoded]) {
						continue
					}
					if strict {
						seen["1"+decoded] = true
					} else {
						seen["2"+decoded] = true
					}
					next = append(next, reading{decoded, then.step})
				}
			}
		}
		if len(next) == 0 {
			return false
		}
		texts = next
	}
	return true
}

// settled is whether a path holds nothing to decode or to fold, which a name in any alphabet can say.
func settled(path string) bool {
	if !utf8.ValidString(path) || strings.Contains(path, "%") || blanks.MatchString(path) {
		return false
	}
	for _, letter := range path {
		if letter < 0x80 {
			continue
		}
		if _, ok := lookAlikes[letter]; ok || letter >= 0xe0000 {
			return false
		}
	}
	return true
}

// readingsOf are the ways that servers read a text before they decode it. One folds what the next takes as it stands, or
// drops a byte that the next keeps. It is folded with its control characters too, since %c1%1c is a backslash whose second
// byte is one, and they stay in for the next round, where the first byte may only then be decoded.
//
// It stops once they hold more than most bytes, which is more than evasive goes through.
func readingsOf(text string, step *regexp.Regexp, most int) []reading {
	reads := []reading{}
	at := map[string]int{}
	held := 0
	add := func(read string, with *regexp.Regexp) {
		if i, ok := at[read]; ok {
			if with == dots {
				reads[i].step = dots
			}
			return
		}
		if held <= most {
			at[read] = len(reads)
			reads = append(reads, reading{read, with})
			held += len(read)
		}
	}
	add(text, step)
	add(blank(text), step)
	for _, start := range append([]reading{}, reads...) {
		add(widen(start.text, asLetters), start.step)
		add(widen(start.text, asBytes), start.step)
		add(widen(start.text, asWholeBytes), start.step)
		add(widen(start.text, asHalves), start.step)
		add(widen(start.text, asHalfLetters), start.step)
		add(widen(start.text, asRest), stepUp)
		add(widen(start.text, asRestLetters), stepUp)
	}
	for _, start := range append([]reading{}, reads...) {
		for _, bytes := range []*regexp.Regexp{nil, unused, retired} {
			kept := start.text
			if bytes != nil {
				kept = bytes.ReplaceAllString(start.text, "")
			}
			add(kept, start.step)
			add(loneLeads.ReplaceAllString(kept, "${1}"), start.step)
		}
	}
	for _, start := range append([]reading{}, reads...) {
		if held > most {
			break
		}
		folded := fold(start.text)
		add(folded, start.step)
		add(cutShort(folded, overlong), start.step)
		add(cutShort(folded, overlongLast), start.step)
		add(cutShort(folded, overlongAlone), start.step)
	}
	for _, read := range append([]reading{}, reads...) {
		add(blank(read.text), read.step)
	}
	for _, read := range append([]reading{}, reads...) {
		if held > most {
			break
		}
		marked := cutStep.ReplaceAllStringFunc(strays.ReplaceAllStringFunc(read.text, orMarked), cutAt)
		if strayless := marks.Replace(marked); strayless != read.text {
			add(strayless, stepUp)
		}
	}
	return reads
}

// widen is a text with each %u002e put as the character it stands for.
func widen(text string, wide func(codes []uint16) string) string {
	return wideEscapes.ReplaceAllStringFunc(text, func(found string) string {
		codes := []uint16{}
		for _, hex := range strings.Split(strings.ToLower(strings.ReplaceAll(found, "\x00", ""))[2:], "%u") {
			code, _ := strconv.ParseUint(hex, 16, 16)
			codes = append(codes, uint16(code))
		}
		return wide(codes)
	})
}

// fold is a text with each look-alike, such as the full-width dot, put as the character it is taken for.
func fold(text string) string {
	return letters.ReplaceAllStringFunc(text, func(found string) string {
		letter := character(found)
		if letter >= 0xe0000 && letter <= 0xe0fff {
			return "\x00"
		}
		if same, ok := lookAlikes[letter]; ok {
			return same
		}
		return found
	})
}

// cutShort is a text with each ASCII character that is written in more bytes than it takes, such as %c0%ae, put as that
// character.
func cutShort(text string, overlong *regexp.Regexp) string {
	return overlong.ReplaceAllStringFunc(text, func(found string) string {
		parts := overlong.FindStringSubmatch(found)
		high := []rune(strings.Join(parts[1:6], ""))
		last := []rune(parts[6])
		return string((high[0]&1)<<6 | last[0]&0x3f)
	})
}

// lookAlikes is what each character in looks reads as, and each that shows nothing, which a server may drop, as a NUL. The
// last block of those, U+E0000 to U+E0FFF, is too long for a map.
var lookAlikes = readAs(looks)

func readAs(looks map[string]string) map[rune]string {
	read := map[rune]string{}
	for same, letters := range looks {
		for _, letter := range letters {
			read[letter] = same
		}
	}
	// Unicode's Default_Ignorable_Code_Point, and the control characters past ASCII.
	for _, unseen := range [][2]rune{
		{0x80, 0x9f}, {0xad, 0xad}, {0x34f, 0x34f}, {0x61c, 0x61c}, {0x115f, 0x1160}, {0x17b4, 0x17b5}, {0x180b, 0x180f},
		{0x200b, 0x200f}, {0x202a, 0x202e}, {0x2060, 0x206f}, {0x3164, 0x3164}, {0xfe00, 0xfe0f}, {0xfeff, 0xfeff},
		{0xffa0, 0xffa0}, {0xfff0, 0xfff8}, {0x1bca0, 0x1bca3}, {0x1d173, 0x1d17a},
	} {
		for letter := unseen[0]; letter <= unseen[1]; letter++ {
			read[letter] = "\x00"
		}
	}
	return read
}

// asLetters is what %u00af names, in UTF-8, as one server writes it. Half of a character past U+FFFF is no letter, and one
// may drop it.
func asLetters(codes []uint16) string {
	return latin1(strings.ReplaceAll(string(utf16.Decode(codes)), "\ufffd", "\x00"))
}

// asBytes is what %u00af names, cut to a byte, as another does.
func asBytes(codes []uint16) string {
	each := []rune{}
	for _, code := range codes {
		each = append(each, rune(code&0xff))
	}
	return string(each)
}

// asWholeBytes is that with a NUL for half of a character past U+FFFF.
func asWholeBytes(codes []uint16) string {
	whole := strings.ReplaceAll(string(utf16.Decode(codes)), "\ufffd", "\x00")
	return asBytes(utf16.Encode([]rune(whole)))
}

// asHalves is that with a mark for each half, since a server that decodes each alone may drop both.
func asHalves(codes []uint16) string {
	each := ""
	for _, code := range codes {
		if code >= 0xd800 && code <= 0xdfff {
			each += halfMark
		} else {
			each += string(rune(code & 0xff))
		}
	}
	return each
}

// asHalfLetters is what %u00af names in UTF-8, with a mark for each half of a character past U+FFFF.
func asHalfLetters(codes []uint16) string {
	each := ""
	for _, code := range codes {
		if code >= 0xd800 && code <= 0xdfff {
			each += halfMark
		} else {
			each += latin1(string(rune(code)))
		}
	}
	return each
}

// asRest keeps the low bytes of the codes left after the server drops both halves.
func asRest(codes []uint16) string {
	return strings.ReplaceAll(asHalves(codes), halfMark, "")
}

// asRestLetters reads those same codes as letters.
func asRestLetters(codes []uint16) string {
	rest := []uint16{}
	for _, code := range codes {
		if code < 0xd800 || code > 0xdfff {
			rest = append(rest, code)
		}
	}
	return asLetters(rest)
}

// cutAt ends a cut step where a server may end it. A server that ends at one kind of stray byte drops none of that
// kind, so a name whose initials are all of one, \xc9.\xc9.\xc9tude.pdf, is no step.
func cutAt(found string) string {
	parts := cutStep.FindStringSubmatch(found)
	if isAll(parts[2], parts[4]) && isAll(parts[3], parts[4]) {
		return found
	}
	return parts[1] + "..\x00"
}

// isAll is whether a text holds this mark, and nothing else but NULs.
func isAll(text, mark string) bool {
	return strings.Contains(text, mark) && strings.Trim(text, "\x00"+mark) == ""
}

// blank is a text with each control character, space and DEL as a NUL, and no more of them in a row than a character has
// bytes.
func blank(text string) string {
	return manyBlanks.ReplaceAllString(blanks.ReplaceAllString(text, "\x00"), sixBlanks)
}

// orMarked is a mark for a stray byte, and any whole character as it stands.
func orMarked(found string) string {
	if utf8.RuneCountInString(found) > 1 {
		return found
	}
	if found < "\u00c0" {
		return laterMark
	}
	if found < "\u00f5" {
		return firstMark
	}
	if found < "\u00f8" {
		return tooHighMark
	}
	if found < "\u00fe" {
		return oldMark
	}
	return wasteMark
}

// character is the one that a match of letter spells.
func character(found string) rune {
	bytes := []byte{}
	for _, one := range strings.ReplaceAll(found, "\x00", "") {
		bytes = append(bytes, byte(one))
	}
	letter, _ := utf8.DecodeRune(bytes)
	return letter
}

// latin1 is a text with each of its bytes as a character of its own, which a pattern can name.
func latin1(text string) string {
	each := make([]rune, len(text))
	for i := 0; i < len(text); i++ {
		each[i] = rune(text[i])
	}
	return string(each)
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
