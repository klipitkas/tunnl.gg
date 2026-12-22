package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

func TestPacedBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		data := bytes.Repeat([]byte("x"), 1000)
		slowed := 0
		body := &pacedBody{
			ReadCloser: io.NopCloser(bytes.NewReader(data)),
			ctx:        t.Context(),
			after:      200,
			rate:       100,
			onSlow:     func() { slowed++ },
		}
		start := time.Now()
		head := make([]byte, 200)
		if _, err := io.ReadFull(body, head); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != 0 {
			t.Errorf("the first 200 bytes took %v, want no wait", took)
		}
		if slowed != 0 || body.slowed {
			t.Error("the body counts as slowed before any of it was")
		}
		rest, err := io.ReadAll(body)
		if err != nil {
			t.Fatal(err)
		}
		if len(rest) != 800 {
			t.Fatalf("read %d more bytes, want 800", len(rest))
		}
		// 800 bytes at 100 a second; the first read of them doesn't wait
		if took := time.Since(start); took < 7*time.Second || took > 8*time.Second {
			t.Errorf("the other 800 bytes took %v, want about 8s", took)
		}
		if slowed != 1 || !body.slowed {
			t.Errorf("onSlow ran %d times, want once", slowed)
		}
	})
}

func TestPacedBodyExactSizeIsNotSlowed(t *testing.T) {
	body := &pacedBody{
		ReadCloser: io.NopCloser(strings.NewReader("12345")),
		ctx:        t.Context(),
		after:      5,
		rate:       1,
		onSlow:     func() { t.Error("a body of exactly the full-speed size was slowed") },
	}
	if got, err := io.ReadAll(body); err != nil || string(got) != "12345" {
		t.Fatalf("ReadAll = %q, %v", got, err)
	}
}

func TestPacedBodyNoSavedUpSpeed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		body := &pacedBody{
			ReadCloser: io.NopCloser(bytes.NewReader(make([]byte, 1000))),
			ctx:        t.Context(),
			after:      1,
			rate:       100,
		}
		if _, err := io.ReadFull(body, make([]byte, 101)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute) // an app that stops sending for a while
		start := time.Now()
		if _, err := io.ReadFull(body, make([]byte, 500)); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took < 4*time.Second {
			t.Errorf("500 bytes after a pause took %v, want about 5s", took)
		}
	})
}

func TestPacedBodyStopsWhenVisitorLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		body := &pacedBody{
			ReadCloser: io.NopCloser(bytes.NewReader(make([]byte, 1000))),
			ctx:        ctx,
			after:      1,
			rate:       1,
		}
		if _, err := io.ReadFull(body, make([]byte, 2)); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		_, err := body.Read(make([]byte, 10))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read error = %v, want context.Canceled", err)
		}
		if took := time.Since(start); took != 100*time.Millisecond {
			t.Errorf("Read returned after %v, want 100ms", took)
		}
	})
}

func TestFormatSpeedAndSize(t *testing.T) {
	for in, want := range map[int64]string{125_000: "1 Mbit/s", 250_000: "2 Mbit/s", 187_500: "1.5 Mbit/s", 62_500: "500 kbit/s"} {
		if got := formatSpeed(in); got != want {
			t.Errorf("formatSpeed(%d) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[int64]string{4 << 20: "4 MB", 1 << 30: "1 GB", 1536 << 10: "1.5 MB"} {
		if got := formatSize(in); got != want {
			t.Errorf("formatSize(%d) = %q, want %q", in, got, want)
		}
	}
}

// bigAndSmall serves size bytes at /big and a few at /small.
func bigAndSmall(size int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.Write(bytes.Repeat([]byte("b"), size))
			return
		}
		w.Write([]byte("small"))
	})
}

func TestE2E_LargeResponsesSlowed(t *testing.T) {
	srv := newTestServer(t)
	limits := config.FreeLimits()
	limits.FullSpeedBytes = 64 << 10
	limits.SlowBytesPerSecond = 62_500
	limits.SpeedNote = "Pro sends them at full speed: https://example.com/pricing"
	srv.SetFreeLimits(limits)
	tt := openTunnel(t, srv, serveSSH(t, srv), anonymousClient(), bigAndSmall(128<<10))

	if out := tt.output.String(); !strings.Contains(out, "500 kbit/s") || !strings.Contains(out, "after the first 64.0 KB of each response") {
		t.Errorf("the banner doesn't show the speed limit:\n%s", out)
	}

	start := time.Now()
	small, _ := io.ReadAll(tt.get(t, "/small").Body)
	if string(small) != "small" {
		t.Fatalf("/small = %q", small)
	}
	if got := srv.metrics.slowed.Load(); got != 0 {
		t.Fatalf("%d responses slowed after a small one, want 0", got)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("/small took %v", took)
	}

	for range 2 {
		start = time.Now()
		big, err := io.ReadAll(tt.get(t, "/big").Body)
		if err != nil || len(big) != 128<<10 {
			t.Fatalf("/big: read %d bytes, %v; want all %d", len(big), err, 128<<10)
		}
		// The second 64 KB at 62.5 KB a second, less the first slowed read
		if took := time.Since(start); took < 700*time.Millisecond {
			t.Errorf("/big took %v, want about 0.9s", took)
		}
	}
	if got := srv.metrics.slowed.Load(); got != 2 {
		t.Errorf("%d responses slowed, want 2", got)
	}
	waitFor(t, "the request log to explain it", func() bool {
		return strings.Count(tt.output.String(), "slowed to 500 kbit/s after 64.0 KB") == 2
	})
	out := tt.output.String()
	if n := strings.Count(out, "A response passed 64.0 KB, so the rest of it goes at 500 kbit/s."); n != 1 {
		t.Errorf("the notice was shown %d times, want once:\n%s", n, out)
	}
	if !strings.Contains(out, "Pro sends them at full speed: https://example.com/pricing") {
		t.Errorf("the notice lacks the note:\n%s", out)
	}
}

func TestE2E_LargeResponsesFullSpeedByDefault(t *testing.T) {
	srv := newTestServer(t)
	limits := config.FreeLimits()
	limits.FullSpeedBytes = 64 << 10 // without a speed, nothing is slowed
	srv.SetFreeLimits(limits)
	tt := openTunnel(t, srv, serveSSH(t, srv), anonymousClient(), bigAndSmall(4<<20))

	start := time.Now()
	big, err := io.ReadAll(tt.get(t, "/big").Body)
	if err != nil || len(big) != 4<<20 {
		t.Fatalf("/big: read %d bytes, %v", len(big), err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("/big took %v at full speed", took)
	}
	if got := srv.metrics.slowed.Load(); got != 0 {
		t.Errorf("%d responses slowed, want 0", got)
	}
	if out := tt.output.String(); strings.Contains(out, "of each response") {
		t.Errorf("the banner shows a speed limit that isn't set:\n%s", out)
	}
}
