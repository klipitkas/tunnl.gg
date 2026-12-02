package server

import (
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// Unattended clients, e.g. a service that reconnects every few seconds,
// keep retrying a connection the stable gate refuses. Logging every refusal
// fills the journal (millions of lines a day), so refusalLog logs a key's
// first refusal in refusalKeyEvery and sums up the rest every
// refusalSummaryEvery.
const (
	refusalKeyEvery     = 24 * time.Hour
	refusalSummaryEvery = 10 * time.Minute
	// Keys remembered at once; past it, new keys are only counted
	refusalMaxKeys = 100_000
)

type refusalLog struct {
	total atomic.Uint64 // every refusal, for the metrics

	mu     sync.Mutex
	logged map[string]time.Time // key fingerprint → when its refusal was last logged
	// The current summary period: from start, refusals counted and the
	// distinct keys and IPs they came from
	start time.Time
	count int
	keys  map[string]struct{}
	ips   map[string]struct{}
}

// refused records a stable-gate refusal of the client at ip with the key
// fingerprint fp, and logs it unless the key was logged lately.
func (r *refusalLog) refused(ip, fp string, now time.Time) {
	r.total.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.logged == nil {
		r.logged = map[string]time.Time{}
	}
	if !r.start.IsZero() && now.Sub(r.start) >= refusalSummaryEvery {
		r.summarize(now)
	}
	if r.start.IsZero() {
		r.start, r.keys, r.ips = now, map[string]struct{}{}, map[string]struct{}{}
	}
	r.count++
	if len(r.keys) < refusalMaxKeys {
		r.keys[fp] = struct{}{}
	}
	if len(r.ips) < refusalMaxKeys {
		r.ips[ip] = struct{}{}
	}
	if last, ok := r.logged[fp]; ok && now.Sub(last) < refusalKeyEvery {
		return
	}
	if len(r.logged) < refusalMaxKeys {
		r.logged[fp] = now
	}
	log.Printf("Stable connection refused from %s: key %s didn't pass the stable gate (its retries for a day are only counted in the summaries)", ip, fp)
}

// summarize logs the current period's counts and ends it, and forgets the
// keys logged refusalKeyEvery or longer ago. Hold r.mu.
func (r *refusalLog) summarize(now time.Time) {
	log.Printf("Stable gate refused %d connections from %d keys and %d IPs between %s and %s UTC",
		r.count, len(r.keys), len(r.ips), r.start.UTC().Format("15:04"), now.UTC().Format("15:04"))
	r.start, r.count, r.keys, r.ips = time.Time{}, 0, nil, nil
	for fp, at := range r.logged {
		if now.Sub(at) >= refusalKeyEvery {
			delete(r.logged, fp)
		}
	}
}
