package server

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/clientip"
	"github.com/klipitkas/tunnl.gg/pkg/config"
	"github.com/klipitkas/tunnl.gg/pkg/tunnel"
)

// Exercise the real request handler with an in-process backend. This isolates
// relay allocations from TLS, SSH, sockets and generator timing. Request/writer
// construction is included identically in both measurements. Recreate the
// tunnel outside the timer every 100 requests to stay below its abuse budgets.
func BenchmarkRequestAllocations(b *testing.B) {
	for _, tc := range []struct {
		name             string
		upload, response int
		inspect, missing bool
		ipv4             bool
		forwarded        bool
	}{
		{name: "GET1KiB", response: 1024},
		{name: "GET1KiBIPv4", response: 1024, ipv4: true},
		{name: "GET1KiBTrustedProxy", response: 1024, forwarded: true},
		{name: "GET64KiB", response: 65536},
		{name: "Upload16KiB", upload: 16384, response: 1024},
		{name: "Inspected16KiB", response: 16384, inspect: true},
		{name: "Inspected15000B", response: 15000, inspect: true},
		{name: "MissingTunnel", missing: true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := &Server{domain: config.DefaultDomain, tunnels: make(map[string]*tunnel.Tunnel),
				transfer:      newTransferMeter(),
				reqPerVisitor: newConnLimiter(config.MaxInFlightPerVisitor),
				reqPerTunnel:  newConnLimiter(config.MaxInFlightPerTunnel)}
			if tc.forwarded {
				var err error
				s.clientIPs, err = clientip.Parse("10.0.0.0/8")
				if err != nil {
					b.Fatal(err)
				}
			}
			payload := make([]byte, tc.response)
			upload := make([]byte, tc.upload)
			var tun *tunnel.Tunnel
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if i%100 == 0 {
					b.StopTimer()
					if tun != nil {
						tun.Close()
					}
					tun = tunnel.New("allocation-bench", nil, "", 80, "")
					tun.Limits.BrowserWarning = false
					tun.AwaitOptions()
					tun.SetOptions(tunnel.Options{})
					tun.Transport().RegisterProtocol("http", allocationBackend{payload: payload, upload: int64(tc.upload)})
					if tc.inspect {
						tun.EnableInspector()
					}
					if !tc.missing {
						s.tunnels[tun.Subdomain] = tun
					}
					b.StartTimer()
				}
				method := http.MethodGet
				var body io.Reader
				if tc.upload > 0 {
					method = http.MethodPost
					body = bytes.NewReader(upload)
				}
				r := httptest.NewRequest(method, "https://allocation-bench.tunnl.gg/path?q=value", body)
				r.RemoteAddr = "[2001:db8:1234:5678::1]:1234"
				if tc.ipv4 {
					r.RemoteAddr = "198.51.100.1:1234"
				}
				if tc.forwarded {
					r.RemoteAddr = "10.0.0.5:1234"
					r.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.7, 10.0.0.8")
				}
				w := &allocationRecorder{ResponseRecorder: httptest.NewRecorder()}
				s.ServeHTTP(w, r)
				want := http.StatusOK
				if tc.missing {
					want = http.StatusNotFound
				}
				if w.Code != want {
					b.Fatalf("status %d, want %d", w.Code, want)
				}
				if !tc.missing && w.Body.Len() != tc.response {
					b.Fatalf("body length %d", w.Body.Len())
				}
			}
			b.StopTimer()
			if tun != nil {
				tun.Close()
			}
		})
	}
}

// Real HTTP writers support deadlines. Avoid measuring unsupported-operation
// errors from httptest.ResponseRecorder as if they were relay allocations.
type allocationRecorder struct{ *httptest.ResponseRecorder }

func (*allocationRecorder) SetReadDeadline(time.Time) error  { return nil }
func (*allocationRecorder) SetWriteDeadline(time.Time) error { return nil }

type allocationBackend struct {
	payload []byte
	upload  int64
}

func (t allocationBackend) RoundTrip(r *http.Request) (*http.Response, error) {
	var n int64
	if r.Body != nil {
		n, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	status := http.StatusOK
	if n != t.upload {
		status = http.StatusBadRequest
	}
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(t.payload)), ContentLength: int64(len(t.payload)), Request: r}, nil
}

// BenchmarkParallelRequests measures multi-core throughput and mutex contention
// across many concurrent tunnels. Run with -benchtime=100000x so every request
// stays within the per-tunnel burst budget and returns 200 OK.
func BenchmarkParallelRequests(b *testing.B) {
	const numTunnels = 512
	s := &Server{
		domain:        config.DefaultDomain,
		tunnels:       make(map[string]*tunnel.Tunnel, numTunnels),
		transfer:      newTransferMeter(),
		reqPerVisitor: newConnLimiter(1_000_000),
		reqPerTunnel:  newConnLimiter(1_000_000),
	}
	payload := make([]byte, 1024)
	subs := make([]string, numTunnels)
	for i := range numTunnels {
		sub := fmt.Sprintf("bench-tunnel-%03d", i)
		subs[i] = sub
		tun := tunnel.New(sub, nil, "", 80, fmt.Sprintf("198.51.100.%d", (i%250)+1))
		tun.Limits.BrowserWarning = false
		tun.Limits.DailyTransfer = config.FreeDailyTransfer
		tun.TransferKeys = []string{fmt.Sprintf("198.51.100.%d", (i%250)+1)}
		tun.AwaitOptions()
		tun.SetOptions(tunnel.Options{})
		tun.Transport().RegisterProtocol("http", allocationBackend{payload: payload})
		s.tunnels[sub] = tun
	}
	b.Cleanup(func() {
		for _, tun := range s.tunnels {
			tun.Close()
		}
	})

	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := seq.Add(1)
			sub := subs[n%numTunnels]
			r := httptest.NewRequest(http.MethodGet, "https://"+sub+"."+config.DefaultDomain+"/path?q=1", nil)
			r.RemoteAddr = fmt.Sprintf("203.0.113.%d:1234", (n%250)+1)
			w := &allocationRecorder{ResponseRecorder: httptest.NewRecorder()}
			s.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				b.Fatalf("status %d, want 200", w.Code)
			}
		}
	})
}
