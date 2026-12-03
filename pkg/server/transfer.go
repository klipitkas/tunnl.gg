package server

import (
	"log"
	"strconv"
	"sync"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/tunnel"
)

const transferShards = 64

type transferShard struct {
	mu    sync.Mutex
	day   int64 // days since the epoch, UTC
	bytes map[string]int64
}

// transferMeter counts the bytes each tunnel owner sends through its tunnels
// in the current UTC day, for Limits.DailyTransfer. Counts live in memory,
// so a restart starts the day over. Sharded to avoid cross-core mutex
// contention on the HTTP request hot path.
type transferMeter struct {
	shards [transferShards]transferShard
	now    func() time.Time // for tests
}

func newTransferMeter() *transferMeter {
	return &transferMeter{now: time.Now}
}

func (m *transferMeter) shard(key string) *transferShard {
	return &m.shards[shardIndex(key, transferShards-1)]
}

func (m *transferMeter) currentDay() int64 {
	return m.now().Unix() / 86400
}

// resetIfStale starts the shard's counts over when the day changes. Call with s.mu held.
func (s *transferShard) resetIfStale(day int64) {
	if s.day != day {
		s.day = day
		clear(s.bytes)
	}
}

// over reports whether any of keys used up limit today; a zero limit never
// is.
func (m *transferMeter) over(keys []string, limit int64) bool {
	if limit <= 0 || len(keys) == 0 {
		return false
	}
	day := m.currentDay()
	for _, k := range keys {
		s := m.shard(k)
		s.mu.Lock()
		over := s.day == day && s.bytes[k] >= limit
		s.mu.Unlock()
		if over {
			return true
		}
	}
	return false
}

// add counts n bytes for each of keys, and reports whether they took any to
// limit. Without a limit nothing is counted.
func (m *transferMeter) add(keys []string, n, limit int64) (reached bool) {
	if n <= 0 || limit <= 0 || len(keys) == 0 {
		return false
	}
	day := m.currentDay()
	for _, k := range keys {
		s := m.shard(k)
		s.mu.Lock()
		s.resetIfStale(day)
		if s.bytes == nil {
			s.bytes = make(map[string]int64)
		}
		before := s.bytes[k]
		s.bytes[k] = before + n
		if before < limit && before+n >= limit {
			reached = true
		}
		s.mu.Unlock()
	}
	return reached
}

// used is the most any of keys sent today.
func (m *transferMeter) used(keys []string) int64 {
	if len(keys) == 0 {
		return 0
	}
	day := m.currentDay()
	var most int64
	for _, k := range keys {
		s := m.shard(k)
		s.mu.Lock()
		if s.day == day {
			most = max(most, s.bytes[k])
		}
		s.mu.Unlock()
	}
	return most
}

// TransferCounts returns the bytes each tunnel owner sent through its tunnels
// today, by key, and the UTC day they're for, to keep them across restarts
// with RestoreTransferCounts.
func (s *Server) TransferCounts() (day time.Time, counts map[string]int64) {
	m := s.transfer
	today := m.currentDay()
	counts = make(map[string]int64)
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		sh.resetIfStale(today)
		for k, n := range sh.bytes {
			counts[k] = n
		}
		sh.mu.Unlock()
	}
	return time.Unix(today*86400, 0).UTC(), counts
}

// RestoreTransferCounts adds counts saved by TransferCounts, if they're for
// today, and reports whether they were.
func (s *Server) RestoreTransferCounts(day time.Time, counts map[string]int64) bool {
	m := s.transfer
	today := m.currentDay()
	if day.Unix()/86400 != today || day.Unix()%86400 != 0 {
		return false
	}
	for k, n := range counts {
		sh := m.shard(k)
		sh.mu.Lock()
		sh.resetIfStale(today)
		if sh.bytes == nil {
			sh.bytes = make(map[string]int64)
		}
		sh.bytes[k] += n
		sh.mu.Unlock()
	}
	return true
}

// untilReset is how long until the counts start over, at midnight UTC.
func (m *transferMeter) untilReset() time.Duration {
	now := m.now().UTC()
	return now.Truncate(24 * time.Hour).Add(24 * time.Hour).Sub(now)
}

// transferKeys are who a tunnel's transfer counts against: its account; or
// for the stable user (owner is its key), both the key and the client IP, so
// neither a new key nor a new address gets a fresh limit; or else its client
// IP. IPv6 counts by /64, which one client can rotate through.
func transferKeys(accountID, owner, clientIP string) []string {
	switch {
	case accountID != "":
		return []string{"account:" + accountID}
	case owner != "":
		return []string{"key:" + owner, visitorKey(clientIP)}
	}
	return []string{visitorKey(clientIP)}
}

// countTransfer counts a request's bytes against the tunnel's owner, and
// tells the owner when that reaches the daily limit.
func (s *Server) countTransfer(tun *tunnel.Tunnel, in, out int64) {
	limit := tun.Limits.DailyTransfer
	if !s.transfer.add(tun.TransferKeys, max(in, 0)+max(out, 0), limit) {
		return
	}
	log.Printf("Tunnel %s: its owner reached the daily transfer limit (%s)", tun.Subdomain, formatLimit(limit))
	if logger := tun.Logger(); logger != nil {
		msg := "Reached the daily transfer limit of " + formatLimit(limit) +
			" for your tunnels: visitors get HTTP 429 until it resets at 00:00 UTC."
		if note := tun.Limits.TransferNote; note != "" {
			msg += " " + note
		}
		logger.Notice(msg)
	}
}

// formatLimit writes whole gigabytes as "5 GB", like the documented limits.
func formatLimit(b int64) string {
	if b > 0 && b%(1<<30) == 0 {
		return strconv.FormatInt(b>>30, 10) + " GB"
	}
	return tunnel.FormatBytes(b)
}
