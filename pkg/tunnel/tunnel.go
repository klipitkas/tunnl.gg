package tunnel

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

// Tunnel represents an active SSH tunnel
type Tunnel struct {
	Bandwidth      BandwidthSink // optional, immutable after registration
	Subdomain      string
	opener         ChannelOpener // SSH connection to the tunnel client
	CreatedAt      time.Time
	LastActive     time.Time
	inFlight       int // requests and WebSockets currently open
	BindAddr       string
	BindPort       uint32
	ClientIP       string        // SSH client IP that created this tunnel
	AccountID      string        // the account whose key opened it, or "" for anonymous clients
	Stable         bool          // its subdomain stays with its key or account; set before the tunnel is shared
	TransferKeys   []string      // who its transfer counts against, for Limits.DailyTransfer; set before the tunnel is shared
	Limits         config.Limits // set before the tunnel is shared, then read-only
	mu             sync.Mutex
	rateLimiter    *RateLimiter      // Tunnel-wide rate limit across all visitors
	visitorLimiter *KeyedRateLimiter // Per-visitor rate limit
	passwordFails  *KeyedRateLimiter // Per-visitor budget of wrong passwords
	transport      *http.Transport   // Reusable HTTP transport for proxying
	pendingOpens   chan struct{}     // slots for channel opens awaiting the client's answer
	logger         *RequestLogger    // Async request logger for SSH terminal output
	traffic        trafficCounters   // since the server last took them; see TakeTraffic
	inspector      *Inspector        // the latest requests, if the tunnel's limits allow it
	baseOpts       Options           // saved settings, e.g. for an account's subdomain
	opts           Options           // what the client asked for in the ssh command; overrides baseOpts
	optsSet        bool              // opts are final; until then, requests wait
	optsReady      chan struct{}     // closed once opts are final or the tunnel closes; nil if never awaited
	releaseOnce    sync.Once
	closed         bool
	failureNoted   atomic.Bool // see FirstFailure
	slowNoted      atomic.Bool // see FirstSlowed

	// For failing fast once the client stops answering; see acquireOpen
	lastOpenProgress  atomic.Int64  // when a channel open was last sent or answered, in Unix nanoseconds
	unresponsiveAfter time.Duration // tests shorten it
}

// Retain channels for another burst without repeating the SSH channel-open
// round trip. These are already-opened channels, not preallocated connections;
// the transport still expires them after 90 seconds idle.
const maxIdleChannelsPerTunnel = 32

// New creates a new tunnel that forwards traffic to the client over opener
func New(subdomain string, opener ChannelOpener, bindAddr string, bindPort uint32, clientIP string) *Tunnel {
	now := time.Now()
	t := &Tunnel{
		Subdomain:    subdomain,
		opener:       opener,
		CreatedAt:    now,
		LastActive:   now,
		BindAddr:     bindAddr,
		BindPort:     bindPort,
		ClientIP:     clientIP,
		Limits:       config.FreeLimits(),
		rateLimiter:  NewRateLimiter(config.RequestsPerSecond, config.BurstSize),
		pendingOpens: make(chan struct{}, config.MaxPendingChannelOpens),
		visitorLimiter: NewKeyedRateLimiter(
			config.VisitorRequestsPerSecond,
			config.VisitorBurstSize,
			config.MaxTrackedVisitors,
		),
		passwordFails: NewKeyedRateLimiter(
			config.PasswordFailuresPerSecond,
			config.PasswordFailureBurst,
			config.MaxTrackedVisitors,
		),
	}
	t.unresponsiveAfter = unresponsiveAfter
	observer, _ := opener.(ChannelObserver)
	t.transport = &http.Transport{
		// Every request goes to the client over an SSH channel, whatever the URL
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := t.dial(ctx)
			if err != nil {
				return nil, err
			}
			if observer != nil {
				c.observer = observer
				c.lastUse.Store(time.Now().UnixNano())
			}
			return c, nil
		},
		// Keep the same bound per host and across the whole tunnel, including
		// requests that spell the public host differently (e.g. with a port).
		MaxIdleConns:        maxIdleChannelsPerTunnel,
		MaxIdleConnsPerHost: maxIdleChannelsPerTunnel,
		IdleConnTimeout:     90 * time.Second,
	}
	return t
}

// RequestActivity keeps a request or WebSocket in flight until End is called.
// Use the pointer returned by BeginRequest; a RequestActivity must not be copied.
type RequestActivity struct {
	tunnel *Tunnel
	ended  bool // guarded by tunnel.mu, together with inFlight and LastActive
}

// BeginRequest marks a request or WebSocket as in flight. Call End on the
// returned activity when it finishes, usually with defer t.BeginRequest().End().
// Long-lived streams and WebSockets keep the tunnel active until then.
func (t *Tunnel) BeginRequest() *RequestActivity {
	// Keep construction small enough to inline so a deferred activity can stay
	// on the caller's stack. Keep the locked bookkeeping in a separate helper.
	t.beginRequest()
	return &RequestActivity{tunnel: t}
}

func (t *Tunnel) beginRequest() {
	t.mu.Lock()
	t.inFlight++
	t.LastActive = time.Now()
	t.mu.Unlock()
}

// End records completion exactly once, refreshing the tunnel's idle timer.
// It is safe to call repeatedly or concurrently; every call waits for the
// first completion to finish updating the tunnel.
func (a *RequestActivity) End() {
	t := a.tunnel
	t.mu.Lock()
	if !a.ended {
		a.ended = true
		t.inFlight--
		t.LastActive = time.Now()
	}
	t.mu.Unlock()
}

// IsExpired returns true if the tunnel has been inactive for too long or exceeded max lifetime.
// A tunnel with requests or WebSockets in flight is never inactive. Limits
// that are zero don't apply.
func (t *Tunnel) IsExpired() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	idle, lifetime := t.Limits.InactivityTimeout, t.Limits.MaxLifetime
	return (idle > 0 && t.inFlight == 0 && time.Since(t.LastActive) > idle) ||
		(lifetime > 0 && time.Since(t.CreatedAt) > lifetime)
}

// AllowRequest checks if a request from visitor is allowed by the rate limiters.
// The visitor's own limit is checked first so a visitor who is already throttled
// does not drain the tunnel-wide budget shared with everyone else.
func (t *Tunnel) AllowRequest(visitor string) bool {
	if !t.visitorLimiter.Allow(visitor) {
		return false
	}
	return t.rateLimiter.Allow()
}

// PasswordTriesLeft reports whether visitor may try a password. Check it
// before the password, so a visitor out of tries learns nothing from a guess.
func (t *Tunnel) PasswordTriesLeft(visitor string) bool {
	return t.passwordFails.Available(visitor)
}

// PasswordFailed records a wrong password from visitor.
func (t *Tunnel) PasswordFailed(visitor string) {
	t.passwordFails.Allow(visitor)
}

// SetLogger sets the request logger for SSH terminal output
func (t *Tunnel) SetLogger(l *RequestLogger) {
	t.mu.Lock()
	t.logger = l
	t.mu.Unlock()
}

// FirstFailure reports whether this is the tunnel's first failed request,
// for a hint shown once per tunnel: true the first time it's called only.
func (t *Tunnel) FirstFailure() bool {
	return t.failureNoted.CompareAndSwap(false, true)
}

// FirstSlowed reports whether this is the tunnel's first slowed response, for
// a notice shown once per tunnel: true the first time it's called only.
func (t *Tunnel) FirstSlowed() bool {
	return t.slowNoted.CompareAndSwap(false, true)
}

// Logger returns the request logger, or nil if none is set
func (t *Tunnel) Logger() *RequestLogger {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.logger
}

// Transport returns the reusable HTTP transport for this tunnel
func (t *Tunnel) Transport() *http.Transport {
	return t.transport
}

// PendingOpens returns how many channel opens await the client's answer. At
// config.MaxPendingChannelOpens, further requests wait for one to finish.
func (t *Tunnel) PendingOpens() int {
	return len(t.pendingOpens)
}

// EnableInspector makes the tunnel keep its latest requests. Call it before
// the tunnel is shared.
func (t *Tunnel) EnableInspector() {
	t.mu.Lock()
	t.inspector = NewInspector()
	t.mu.Unlock()
}

// Inspector returns the tunnel's inspector, or nil if it keeps no requests.
func (t *Tunnel) Inspector() *Inspector {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inspector
}

// AwaitOptions makes requests wait for SetOptions, since the client sends
// its options after the tunnel is registered. Call it before the tunnel is
// shared. Without it, the tunnel has no options and requests don't wait.
func (t *Tunnel) AwaitOptions() {
	t.mu.Lock()
	t.optsReady = make(chan struct{})
	t.mu.Unlock()
}

// SetBaseOptions sets saved options, like an account's settings for the
// subdomain. Options from the ssh command override them one by one. It
// applies to requests from then on.
func (t *Tunnel) SetBaseOptions(o Options) {
	t.mu.Lock()
	t.baseOpts = o
	t.mu.Unlock()
}

// SetOptions sets the options from the client's ssh command and lets
// waiting requests through.
func (t *Tunnel) SetOptions(o Options) {
	t.mu.Lock()
	t.opts, t.optsSet = o, true
	t.mu.Unlock()
	t.releaseWaiters()
}

func (t *Tunnel) releaseWaiters() {
	t.mu.Lock()
	ready := t.optsReady
	t.mu.Unlock()
	if ready != nil {
		t.releaseOnce.Do(func() { close(ready) })
	}
}

// Options waits until the tunnel's options are known and returns them. It
// returns false if ctx ends first or the tunnel closes without them: the
// request must not be served, since the options may restrict who gets in.
func (t *Tunnel) Options(ctx context.Context) (Options, bool) {
	return t.options(ctx, 0)
}

// OptionsWithin bounds the wait for initial options. Ready tunnels do not
// allocate a timeout context or timer. Saved options remain live on each call.
// A nonpositive wait adds no deadline beyond ctx.
func (t *Tunnel) OptionsWithin(ctx context.Context, wait time.Duration) (Options, bool) {
	return t.options(ctx, wait)
}

func (t *Tunnel) options(ctx context.Context, wait time.Duration) (Options, bool) {
	if ctx.Err() != nil {
		return Options{}, false
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return Options{}, false
	}
	ready := t.optsReady
	if ready == nil || t.optsSet {
		opts := t.baseOpts.With(t.opts)
		t.mu.Unlock()
		return opts, true
	}
	t.mu.Unlock()
	if wait > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	select {
	case <-ready:
	case <-ctx.Done():
		return Options{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.optsSet || ctx.Err() != nil {
		return Options{}, false
	}
	return t.baseOpts.With(t.opts), true
}

// Close cleans up the tunnel's transport and logger. Open channels close with
// the SSH connection.
func (t *Tunnel) Close() {
	if t.transport != nil {
		t.transport.CloseIdleConnections()
	}
	t.mu.Lock()
	t.closed = true
	l := t.logger
	t.logger = nil
	t.mu.Unlock()
	t.releaseWaiters()
	if l != nil {
		// Don't wait for the log to flush: callers may hold locks, and a client
		// that stopped reading would block the write until its connection
		// closes. The SSH session flushes its own log before this.
		l.CloseWithin(0)
	}
}
