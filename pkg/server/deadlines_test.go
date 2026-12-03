package server

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProxyDeadlinesPreservesContextAndCancellation(t *testing.T) {
	type key struct{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx, cancel := context.WithCancel(context.WithValue(req.Context(), key{}, "origin"))
	defer cancel()
	w, proxied := newProxyDeadlines(ctx, httptest.NewRecorder(), req, time.Minute)
	defer w.stop()
	if proxied.Context().Value(key{}) != "origin" || req.Context().Value(key{}) != nil {
		t.Fatal("composed context was lost or the original request was changed")
	}
	cancel()
	select {
	case <-proxied.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("parent cancellation did not reach the proxied request")
	}
}

func TestProxyDeadlines_CancelsIdleRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w, r := newProxyDeadlines(req.Context(), httptest.NewRecorder(), req, 50*time.Millisecond)
	defer w.stop()

	select {
	case <-r.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("request without progress should be canceled after the idle timeout")
	}
}

func TestProxyDeadlines_ProgressKeepsRequestAlive(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w, r := newProxyDeadlines(req.Context(), httptest.NewRecorder(), req, 100*time.Millisecond)
	defer w.stop()

	// Write for well past the idle timeout, never pausing for longer than it
	for i := 0; i < 10; i++ {
		w.Write([]byte("x"))
		time.Sleep(30 * time.Millisecond)
	}
	if err := r.Context().Err(); err != nil {
		t.Fatalf("request making progress was canceled: %v", err)
	}
}

func TestProxyDeadlines_HTTP2SlowTTFB(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dw, r := newProxyDeadlines(r.Context(), w, r, 500*time.Millisecond)
		defer dw.stop()

		select {
		case <-time.After(150 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		dw.WriteHeader(http.StatusOK)
		_, _ = dw.Write([]byte("slow-ok"))
	}))
	ts.EnableHTTP2 = true
	ts.Config.WriteTimeout = 60 * time.Millisecond
	ts.Config.ReadTimeout = 60 * time.Millisecond
	ts.StartTLS()
	defer ts.Close()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTP/2 slow-TTFB request failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || string(body) != "slow-ok" {
		t.Fatalf("HTTP/2 slow-TTFB: proto=%s status=%d body=%q err=%v", resp.Proto, resp.StatusCode, string(body), err)
	}
}
