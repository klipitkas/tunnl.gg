package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

func TestStripPort(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"with port", "example.com:443", "example.com"},
		{"without port", "example.com", "example.com"},
		{"ipv4 with port", "127.0.0.1:8080", "127.0.0.1"},
		{"ipv6 with port", "[::1]:8080", "::1"},
		{"bracketed ipv6 without port", "[::1]", "::1"},
		{"ipv6 without port", "::1", "::1"},
		{"empty string", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripPort(tt.input); got != tt.want {
				t.Errorf("stripPort(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestIsBrowserRequest(t *testing.T) {
	tests := []struct {
		name      string
		userAgent string
		want      bool
	}{
		{"chrome", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/91.0", true},
		{"firefox", "Mozilla/5.0 (X11; Linux x86_64; rv:89.0) Gecko/20100101 Firefox/89.0", true},
		{"curl", "curl/7.68.0", false},
		{"go http", "Go-http-client/1.1", false},
		{"empty", "", false},
		{"safari", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &http.Request{Header: http.Header{}}
			r.Header.Set("User-Agent", tt.userAgent)
			if got := isBrowserRequest(r); got != tt.want {
				t.Errorf("isBrowserRequest(%q) = %v, want %v", tt.userAgent, got, tt.want)
			}
		})
	}
}

func TestIsWebSocketRequest(t *testing.T) {
	tests := []struct {
		name       string
		upgrade    string
		connection string
		want       bool
	}{
		{"valid websocket", "websocket", "Upgrade", true},
		{"case insensitive", "WebSocket", "upgrade", true},
		{"missing upgrade header", "", "Upgrade", false},
		{"missing connection header", "websocket", "", false},
		{"wrong upgrade value", "http/2", "Upgrade", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &http.Request{Header: http.Header{}}
			if tt.upgrade != "" {
				r.Header.Set("Upgrade", tt.upgrade)
			}
			if tt.connection != "" {
				r.Header.Set("Connection", tt.connection)
			}
			if got := isWebSocketRequest(r); got != tt.want {
				t.Errorf("isWebSocketRequest() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHasWarningCookie(t *testing.T) {
	sub := "test-sub-12345678"
	cookieName := config.WarningCookieName + "_" + sub

	tests := []struct {
		name   string
		cookie *http.Cookie
		stable bool
		want   bool
	}{
		{"no cookie", nil, false, false},
		{"valid cookie", &http.Cookie{Name: cookieName, Value: "1"}, false, true},
		{"day cookie on a stable tunnel", &http.Cookie{Name: cookieName, Value: "1"}, true, true},
		{"week cookie on a stable tunnel", &http.Cookie{Name: cookieName, Value: config.WarningCookieStable}, true, true},
		{"week cookie on a random tunnel", &http.Cookie{Name: cookieName, Value: config.WarningCookieStable}, false, false},
		{"wrong value", &http.Cookie{Name: cookieName, Value: "0"}, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &http.Request{Header: http.Header{}}
			if tt.cookie != nil {
				r.AddCookie(tt.cookie)
			}
			if got := hasWarningCookie(r, sub, tt.stable); got != tt.want {
				t.Errorf("hasWarningCookie() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSetSecurityHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	setSecurityHeaders(w)

	expected := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
		"X-Robots-Tag":           "noindex, nofollow",
	}

	for header, want := range expected {
		if got := w.Header().Get(header); got != want {
			t.Errorf("header %q = %q, want %q", header, got, want)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		name string
		d    time.Duration
		want string
	}{
		{"2 hours", 2 * time.Hour, "2h"},
		{"1 hour", 1 * time.Hour, "1h"},
		{"90 minutes", 90 * time.Minute, "1h"},
		{"45 minutes", 45 * time.Minute, "45m"},
		{"10 minutes", 10 * time.Minute, "10m"},
		{"3 hours", 3 * time.Hour, "3h"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatDuration(tt.d); got != tt.want {
				t.Errorf("formatDuration(%v) = %q, want %q", tt.d, got, tt.want)
			}
		})
	}
}

func TestLimitedReadCloser(t *testing.T) {
	t.Run("within limit", func(t *testing.T) {
		data := "hello world"
		rc := io.NopCloser(strings.NewReader(data))
		lrc := &limitedReadCloser{rc: rc, limit: 100}

		buf, err := io.ReadAll(lrc)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(buf) != data {
			t.Errorf("got %q, want %q", string(buf), data)
		}
	})

	t.Run("exceeds limit", func(t *testing.T) {
		data := "hello world" // 11 bytes
		rc := io.NopCloser(strings.NewReader(data))
		lrc := &limitedReadCloser{rc: rc, limit: 5}

		buf := make([]byte, 20)
		// First read should return up to limit
		n, err := lrc.Read(buf)
		if err != nil {
			t.Fatalf("first read error: %v", err)
		}
		if n != 5 {
			t.Errorf("first read got %d bytes, want 5", n)
		}

		// Second read should error
		_, err = lrc.Read(buf)
		if err == nil {
			t.Error("expected error after exceeding limit")
		}
	})

	t.Run("exactly at limit", func(t *testing.T) {
		data := "hello"
		rc := io.NopCloser(strings.NewReader(data))
		lrc := &limitedReadCloser{rc: rc, limit: int64(len(data))}

		buf, err := io.ReadAll(lrc)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(buf) != data {
			t.Errorf("got %q, want %q", string(buf), data)
		}
	})
}

func TestCopyWithLimits(t *testing.T) {
	t.Run("normal copy", func(t *testing.T) {
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()

		data := []byte("hello world")
		go func() {
			server.Write(data)
			server.Close()
		}()

		dst, dstWriter := net.Pipe()
		defer dst.Close()
		defer dstWriter.Close()

		received := make(chan []byte, 1)
		go func() {
			buf, _ := io.ReadAll(dst)
			received <- buf
		}()

		n, err := copyWithLimits(dstWriter, client, 1024, 5*time.Second)
		dstWriter.Close()

		if err != nil {
			t.Fatalf("copyWithLimits error: %v", err)
		}
		if n != int64(len(data)) {
			t.Errorf("copyWithLimits returned %d bytes, want %d", n, len(data))
		}

		got := <-received
		if string(got) != string(data) {
			t.Errorf("got %q, want %q", string(got), string(data))
		}
	})

	t.Run("transfer limit exceeded", func(t *testing.T) {
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()

		// Write more than limit
		go func() {
			buf := make([]byte, 100)
			for i := 0; i < 100; i++ {
				server.Write(buf)
			}
			server.Close()
		}()

		dst, dstWriter := net.Pipe()
		defer dst.Close()
		defer dstWriter.Close()

		// Drain dst to avoid blocking
		go io.Copy(io.Discard, dst)

		_, err := copyWithLimits(dstWriter, client, 500, 5*time.Second)
		if err == nil || !strings.Contains(err.Error(), "transfer limit exceeded") {
			t.Errorf("expected transfer limit exceeded error, got: %v", err)
		}
	})

	t.Run("idle timeout", func(t *testing.T) {
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()

		dst, dstWriter := net.Pipe()
		defer dst.Close()
		defer dstWriter.Close()

		go io.Copy(io.Discard, dst)

		// Don't write anything — should timeout
		_, err := copyWithLimits(dstWriter, client, 1024, 50*time.Millisecond)
		if err == nil {
			t.Error("expected timeout error, got nil")
		}
	})
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(t.TempDir()+"/host_key", config.DefaultDomain)
	if err != nil {
		t.Fatalf("failed to create test server: %v", err)
	}
	t.Cleanup(func() { s.Stop() })
	return s
}

func TestHTTPRedirectHandler(t *testing.T) {
	s := newTestServer(t)
	handler := s.HTTPRedirectHandler()

	tests := []struct {
		name       string
		host       string
		path       string
		wantCode   int
		wantTarget string
	}{
		{
			"subdomain redirect",
			"test-sub-12345678.tunnl.gg",
			"/foo",
			http.StatusMovedPermanently,
			"https://test-sub-12345678.tunnl.gg/foo",
		},
		{
			"bare domain redirect",
			"tunnl.gg",
			"/",
			http.StatusMovedPermanently,
			"https://tunnl.gg/",
		},
		{
			"bad domain rejected",
			"evil.com",
			"/",
			http.StatusBadRequest,
			"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://"+tt.host+tt.path, nil)
			r.Host = tt.host
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)

			if w.Code != tt.wantCode {
				t.Errorf("status = %d, want %d", w.Code, tt.wantCode)
			}
			if tt.wantTarget != "" {
				loc := w.Header().Get("Location")
				if loc != tt.wantTarget {
					t.Errorf("Location = %q, want %q", loc, tt.wantTarget)
				}
			}
		})
	}
}

func TestStatusCaptureWriter(t *testing.T) {
	t.Run("captures explicit status", func(t *testing.T) {
		rec := httptest.NewRecorder()
		sw := &statusCaptureWriter{ResponseWriter: rec}
		sw.WriteHeader(http.StatusNotFound)

		if sw.status != http.StatusNotFound {
			t.Errorf("status = %d, want %d", sw.status, http.StatusNotFound)
		}
	})

	t.Run("defaults to 200 on Write", func(t *testing.T) {
		rec := httptest.NewRecorder()
		sw := &statusCaptureWriter{ResponseWriter: rec}
		sw.Write([]byte("hello"))

		if sw.status != http.StatusOK {
			t.Errorf("status = %d, want %d", sw.status, http.StatusOK)
		}
	})

	t.Run("first WriteHeader wins", func(t *testing.T) {
		rec := httptest.NewRecorder()
		sw := &statusCaptureWriter{ResponseWriter: rec}
		sw.WriteHeader(http.StatusCreated)
		sw.WriteHeader(http.StatusNotFound)

		if sw.status != http.StatusCreated {
			t.Errorf("status = %d, want %d (first call should win)", sw.status, http.StatusCreated)
		}
	})
}

// An informational response such as 103 Early Hints comes before the final
// one, which must still reach the visitor and be the status that is logged.
func TestStatusCaptureWriterInformationalResponse(t *testing.T) {
	var sw statusCaptureWriter
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw = statusCaptureWriter{ResponseWriter: w}
		w.Header().Set("Link", "</style.css>; rel=preload; as=style")
		sw.WriteHeader(http.StatusEarlyHints)
		sw.WriteHeader(http.StatusNotFound)
		sw.Write([]byte("missing"))
	}))
	defer srv.Close()

	var informational []int
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
		informational = append(informational, code)
		return nil
	}}
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if len(informational) != 1 || informational[0] != http.StatusEarlyHints {
		t.Errorf("informational responses = %v, want [103]", informational)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("visitor got status %d, want %d", resp.StatusCode, http.StatusNotFound)
	}
	if sw.status != http.StatusNotFound {
		t.Errorf("captured status = %d, want %d", sw.status, http.StatusNotFound)
	}
}

func TestRedirectToWarningPage(t *testing.T) {
	s := newTestServer(t)
	sub := "happy-tiger-abcdef01"
	r := httptest.NewRequest("GET", "https://happy-tiger-abcdef01.tunnl.gg/path?q=1", nil)
	r.Host = "happy-tiger-abcdef01.tunnl.gg"
	w := httptest.NewRecorder()

	s.redirectToWarningPage(w, r, sub, false, "192.0.2.1")

	if w.Code != http.StatusTemporaryRedirect {
		t.Errorf("status = %d, want %d", w.Code, http.StatusTemporaryRedirect)
	}

	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://tunnl.gg/#/warning?") {
		t.Errorf("Location = %q, want prefix https://tunnl.gg/#/warning?", loc)
	}
	if !strings.Contains(loc, "redirect="+url.QueryEscape("https://happy-tiger-abcdef01.tunnl.gg/path?q=1")) {
		t.Errorf("Location missing redirect param: %q", loc)
	}
	if !strings.Contains(loc, "subdomain="+url.QueryEscape("happy-tiger-abcdef01.tunnl.gg")) {
		t.Errorf("Location missing subdomain param: %q", loc)
	}
	if strings.Contains(loc, "stable=") {
		t.Errorf("Location for a random subdomain asks for the stable cookie: %q", loc)
	}

	w = httptest.NewRecorder()
	s.redirectToWarningPage(w, r, sub, true, "192.0.2.1")
	if loc := w.Header().Get("Location"); !strings.HasSuffix(loc, "&stable=1") {
		t.Errorf("Location for a stable subdomain = %q, want it to end with &stable=1", loc)
	}

	// A 307 would post the form again to tunnl.gg, which answers 405
	r = httptest.NewRequest(http.MethodPost, "https://happy-tiger-abcdef01.tunnl.gg/auth/callback", strings.NewReader("code=c&state=s"))
	r.Host = "happy-tiger-abcdef01.tunnl.gg"
	w = httptest.NewRecorder()
	s.redirectToWarningPage(w, r, sub, false, "192.0.2.1")
	if w.Code != http.StatusSeeOther {
		t.Errorf("status for a POST = %d, want %d", w.Code, http.StatusSeeOther)
	}
}

func TestPageRedirectStatus(t *testing.T) {
	tests := []struct {
		method string
		want   int
	}{
		{http.MethodGet, http.StatusTemporaryRedirect},
		{http.MethodHead, http.StatusTemporaryRedirect},
		{http.MethodPost, http.StatusSeeOther},
		{http.MethodPut, http.StatusSeeOther},
		{http.MethodDelete, http.StatusSeeOther},
	}

	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, "https://happy-tiger-abcdef01.tunnl.gg/", nil)
			if got := pageRedirectStatus(r); got != tt.want {
				t.Errorf("pageRedirectStatus(%s) = %d, want %d", tt.method, got, tt.want)
			}
		})
	}
}

func TestVisitorKey(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{"ipv4", "192.0.2.1:1234", "192.0.2.1"},
		{"ipv4-mapped ipv6", "[::ffff:192.0.2.1]:1234", "192.0.2.1"},
		{"ipv6 grouped by /64", "[2001:db8:1:2:3:4:5:6]:443", "2001:db8:1:2::/64"},
		{"same /64 same key", "[2001:db8:1:2:ffff:ffff:ffff:ffff]:443", "2001:db8:1:2::/64"},
		{"no port", "192.0.2.1", "192.0.2.1"},
		{"unparseable", "garbage", "garbage"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := visitorKey(tt.remoteAddr); got != tt.want {
				t.Errorf("visitorKey(%q) = %q, want %q", tt.remoteAddr, got, tt.want)
			}
		})
	}
}

func TestServeHTTP_RateLimitThrottlesVisitorWithoutPenalizingOwner(t *testing.T) {
	tt := startTestTunnel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv, sub := tt.srv, tt.sub
	const ownerIP = "127.0.0.1" // the SSH client's address

	request := func(remoteAddr string) int {
		req := httptest.NewRequest(http.MethodGet, "https://"+sub+"."+config.DefaultDomain+"/", nil)
		req.RemoteAddr = remoteAddr
		req.Header.Set("User-Agent", "curl/8.0")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}

	limited := 0
	for i := 0; i < config.VisitorBurstSize*2; i++ {
		if request("198.51.100.7:4321") == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("expected the flooding visitor to be rate limited")
	}

	if srv.GetTunnel(sub) == nil {
		t.Error("tunnel was removed because of visitor traffic")
	}
	if !srv.abuseTracker.GetBlockExpiry(ownerIP).IsZero() {
		t.Error("tunnel owner IP was blocked because of visitor traffic")
	}
	if code := request("203.0.113.9:4321"); code != http.StatusOK {
		t.Errorf("other visitor got status %d, want %d", code, http.StatusOK)
	}
}

func TestServeHTTP_BrowserWarningFollowsLimits(t *testing.T) {
	tt := startTestTunnel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	request := func() int {
		req := httptest.NewRequest(http.MethodGet, "https://"+tt.sub+"."+config.DefaultDomain+"/", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		rec := httptest.NewRecorder()
		tt.srv.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := request(); code != http.StatusTemporaryRedirect {
		t.Errorf("browser on a free tunnel got status %d, want the warning page redirect", code)
	}
	tt.srv.GetTunnel(tt.sub).Limits.BrowserWarning = false
	if code := request(); code != http.StatusOK {
		t.Errorf("browser on a tunnel without the warning got status %d, want %d", code, http.StatusOK)
	}
}

// Sign in with Apple and other form_post logins come back as a cross-site
// POST. With the cookie the post must reach the app intact; without it the
// browser is sent to the warning page with GET.
func TestServeHTTP_BrowserWarningOnFormPost(t *testing.T) {
	var gotBody string
	tt := startTestTunnel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))

	post := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://"+tt.sub+"."+config.DefaultDomain+"/auth/apple/callback", strings.NewReader("code=c&state=s"))
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://appleid.apple.com")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		tt.srv.ServeHTTP(rec, req)
		return rec
	}

	rec := post(nil)
	if rec.Code != http.StatusSeeOther {
		t.Errorf("form post without the cookie got status %d, want %d", rec.Code, http.StatusSeeOther)
	}
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "https://tunnl.gg/#/warning?") {
		t.Errorf("Location = %q, want the warning page", loc)
	}
	if gotBody != "" {
		t.Errorf("app got %q before the visitor accepted the warning", gotBody)
	}

	rec = post(&http.Cookie{Name: config.WarningCookieName + "_" + tt.sub, Value: "1"})
	if rec.Code != http.StatusOK {
		t.Errorf("form post with the cookie got status %d, want %d", rec.Code, http.StatusOK)
	}
	if gotBody != "code=c&state=s" {
		t.Errorf("app got body %q, want the form post", gotBody)
	}
}
