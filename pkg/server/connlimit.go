package server

import (
	"sync"
	"sync/atomic"
)

const connLimiterShards = 64

type connLimiterShard struct {
	mu     sync.Mutex
	counts map[string]int
}

// connLimiter caps the number of concurrent connections per key. Keys are
// removed when their count drops to zero, so memory is bounded by the number
// of open connections. Sharded to avoid cross-core mutex contention on the
// HTTP request hot path.
type connLimiter struct {
	max    atomic.Int64
	held   atomic.Int64
	shards [connLimiterShards]connLimiterShard
}

func newConnLimiter(max int) *connLimiter {
	c := &connLimiter{}
	c.max.Store(int64(max))
	return c
}

func shardIndex(key string, mask uint64) uint64 {
	// Inline FNV-1a 64-bit hash to avoid heap allocations.
	var h uint64 = 14695981039346656037
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= 1099511628211
	}
	return h & mask
}

func (c *connLimiter) shard(key string) *connLimiterShard {
	return &c.shards[shardIndex(key, connLimiterShards-1)]
}

// setMax preserves existing reservations when changing the admission limit.
func (c *connLimiter) setMax(max int) {
	c.max.Store(int64(max))
}

func (c *connLimiter) limit() int {
	return int(c.max.Load())
}

// acquire reserves a connection slot for key, returning false if key is at the limit.
func (c *connLimiter) acquire(key string) bool {
	s := c.shard(key)
	limit := int(c.max.Load())
	s.mu.Lock()
	if s.counts[key] >= limit {
		s.mu.Unlock()
		return false
	}
	if s.counts == nil {
		s.counts = make(map[string]int)
	}
	s.counts[key]++
	s.mu.Unlock()
	c.held.Add(1)
	return true
}

// release frees a slot reserved by a successful acquire.
func (c *connLimiter) release(key string) {
	s := c.shard(key)
	s.mu.Lock()
	n := s.counts[key]
	if n <= 0 {
		s.mu.Unlock()
		return
	}
	if n == 1 {
		delete(s.counts, key)
	} else {
		s.counts[key] = n - 1
	}
	s.mu.Unlock()
	c.held.Add(-1)
}

// busiest returns the most connections any one key holds.
func (c *connLimiter) busiest() int {
	n := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for _, count := range s.counts {
			n = max(n, count)
		}
		s.mu.Unlock()
	}
	return n
}

// total returns the number of connections currently held across all keys.
func (c *connLimiter) total() int {
	return int(c.held.Load())
}

// keyCount returns the number of distinct keys currently tracked.
func (c *connLimiter) keyCount() int {
	n := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		n += len(s.counts)
		s.mu.Unlock()
	}
	return n
}
