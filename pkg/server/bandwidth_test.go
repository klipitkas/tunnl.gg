package server

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/klipitkas/tunnl.gg/pkg/tunnel"
)

func TestResponseClass(t *testing.T) {
	for header, want := range map[string]string{
		"Video/MP4; version=1": "video", "application/dash+xml": "playlist", "application/vnd.apple.mpegurl": "playlist",
		"video/mp2t": "segment", "audio/mpeg": "audio", "image/jpeg": "image", "application/problem+json": "json",
		"application/zip": "archive", "application/octet-stream": "binary", "text/event-stream": "events", "": "other", "x-secret/value": "other",
	} {
		if got := responseClass(header); got != want {
			t.Errorf("%q => %q, want %q", header, got, want)
		}
	}
}

func TestBandwidthLive(t *testing.T) {
	srv, addr := startSSHServer(t)
	var mu sync.Mutex
	type totals struct {
		In, Out                   int64
		Range, Partial, Responses int
	}
	var upload, video, ws totals
	owners := map[string]string{}
	srv.SetBandwidthSink(func(sub, owner string) tunnel.BandwidthSink {
		mu.Lock()
		owners[sub] = owner
		mu.Unlock()
		return func(class string, in, out int64, status int, ranged bool) {
			mu.Lock()
			defer mu.Unlock()
			var b *totals
			switch class {
			case "upload":
				b = &upload
			case "video":
				b = &video
			case "websocket":
				b = &ws
			default:
				t.Errorf("unexpected class %s", class)
				return
			}
			b.In += in
			b.Out += out
			if ranged {
				b.Range++
			}
			if status == 206 {
				b.Partial++
			}
			if status != 0 {
				b.Responses++
			}
		}
	})
	tt := openTunnel(t, srv, addr, stableClient(newTestKey(t)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "video/mp4")
		w.WriteHeader(http.StatusPartialContent)
		io.WriteString(w, "movie")
	}))
	req, _ := http.NewRequest("POST", tt.public.URL, strings.NewReader("body"))
	req.Host = tt.host()
	req.Header.Set("Range", "bytes=0-4")
	resp, err := tt.public.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if data, err := io.ReadAll(resp.Body); err != nil || string(data) != "movie" {
		t.Fatalf("body %q: %v", data, err)
	}
	other := openTunnel(t, srv, addr, anonymousClient(), http.HandlerFunc(echoWebSocketBackend))
	conn, br := other.dialWebSocket(t, "/ws")
	defer conn.Close()
	if _, err = conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(br, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "live relay bytes", func() bool { mu.Lock(); defer mu.Unlock(); return ws.In == 4 && ws.Out >= 4 })
	mu.Lock()
	defer mu.Unlock()
	if !strings.HasPrefix(owners[tt.sub], "key:") || owners[other.sub] != "127.0.0.1" {
		t.Fatal(owners)
	}
	if upload.In != 4 || video.Out != 5 || video.Range != 1 || video.Partial != 1 || video.Responses != 1 || ws.Responses != 1 {
		t.Fatal(upload, video, ws)
	}
}
