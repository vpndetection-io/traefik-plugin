package vpndetection

import (
	"errors"
	"strings"
)

// signals are what block can name.
var signals = []string{
	"vpn", "tor", "pubproxy", "resproxy", "mobproxy", "dcproxy", "ispproxy", "hosting", "relay", "smtp",
}

type rules struct {
	block []string
}

func newRules(config *Config) (*rules, error) {
	r := &rules{}
	for _, entry := range trimmed(config.Block) {
		signal := strings.ToLower(entry)
		if !contains(signals, signal) {
			return nil, errors.New(`vpndetection: block names "` + entry + `", which is none of ` + strings.Join(signals, ", "))
		}
		if !contains(r.block, signal) {
			r.block = append(r.block, signal)
		}
	}
	return r, nil
}

// commonOnRelays are what many of iCloud Private Relay's addresses, and search engines' crawlers, are as well.
var commonOnRelays = []string{"hosting", "pubproxy", "resproxy", "mobproxy", "dcproxy", "ispproxy"}

// judge names the signals of block that a visitor matches. One the answer doesn't have never matches. On a privacy relay
// the relay signal alone says what becomes of its people, whatever else the address is. A bot whose operator vouches for
// its address is never refused, since search engines crawl from hosting networks.
func (r *rules) judge(found *record) []string {
	if found.verifiedBot {
		return nil
	}
	var matched []string
	for _, signal := range r.block {
		if !found.flags[signal] || (found.flags["relay"] && signal != "relay") ||
			(found.sparesLost && contains(commonOnRelays, signal)) {
			continue
		}
		matched = append(matched, signal)
	}
	return matched
}

const neverAnswered = "your plan or your databases don't answer, so it never matches"

const relaysUnknown = "nothing says which addresses are privacy relays, so block's hosting and proxy signals can refuse " +
	"people on iCloud Private Relay: put the Relay IP file in the folder"

// warn names the rules on what no answer has, since nothing else shows that they never match, and those that can catch
// a search engine where no answer says who is one.
func (r *rules) warn(found *record, logger *logger) {
	for _, signal := range r.block {
		if _, known := found.flags[signal]; !known {
			logger.warn("block names " + signal + ", which " + neverAnswered)
		}
	}
	if _, known := found.flags["relay"]; !known {
		for _, signal := range r.block {
			if contains(commonOnRelays, signal) {
				logger.warn(relaysUnknown)
				break
			}
		}
	}
	if !found.hasBots && contains(r.block, "hosting") {
		logger.warn("nothing says which crawlers are genuine, in your plan or your databases, so block's hosting can " +
			"refuse a search engine: name its ranges in allowIps")
	}
}

func contains(list []string, entry string) bool {
	for _, have := range list {
		if have == entry {
			return true
		}
	}
	return false
}
