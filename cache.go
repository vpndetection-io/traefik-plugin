package vpndetection

import (
	"errors"
	"sync"
	"time"
)

// failureTTL is how long a failed lookup is remembered, so that an outage costs an address one wait and not one for
// every request.
const failureTTL = 10 * time.Second

// cache keeps what each address answered. Requests for an address that is being looked up wait for that one lookup.
type cache struct {
	mu      sync.Mutex
	size    int
	ttl     time.Duration
	entries map[string]*entry
	// order is the addresses as they came, so the oldest makes room.
	order []string
}

type entry struct {
	done    chan struct{}
	found   *record
	err     error
	expires time.Time
}

func newCache(size int, ttl time.Duration) *cache {
	return &cache{size: size, ttl: ttl, entries: map[string]*entry{}}
}

func (c *cache) get(key string, fill func() (*record, error)) (*record, error) {
	c.mu.Lock()
	if have, ok := c.entries[key]; ok && (have.expires.IsZero() || time.Now().Before(have.expires)) {
		c.mu.Unlock()
		<-have.done
		return have.found, have.err
	}
	e := &entry{done: make(chan struct{}), err: errUnfinished}
	c.put(key, e)
	c.mu.Unlock()
	// Deferred, so that a lookup that panics leaves no one waiting for it.
	defer c.settle(e)
	found, err := fill()
	e.found = found
	e.err = err
	return found, err
}

var errUnfinished = errors.New("the lookup stopped halfway")

func (c *cache) settle(e *entry) {
	life := c.ttl
	if e.err != nil && failureTTL < life {
		life = failureTTL
	}
	c.mu.Lock()
	e.expires = time.Now().Add(life)
	c.mu.Unlock()
	close(e.done)
}

func (c *cache) put(key string, e *entry) {
	if _, ok := c.entries[key]; !ok {
		c.order = append(c.order, key)
	}
	c.entries[key] = e
	for len(c.order) > c.size {
		delete(c.entries, c.order[0])
		c.order = c.order[1:]
	}
}

// onceEach lets a message through once each interval.
type onceEach struct {
	mu       sync.Mutex
	interval time.Duration
	seen     map[string]time.Time
}

func newOnceEach(interval time.Duration) *onceEach {
	return &onceEach{interval: interval, seen: map[string]time.Time{}}
}

func (o *onceEach) first(message string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	last, seen := o.seen[message]
	if seen && time.Since(last) < o.interval {
		return false
	}
	o.seen[message] = time.Now()
	return true
}
