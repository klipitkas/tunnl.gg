package server

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type copyTestConn struct {
	net.Conn
	reader io.Reader
	writer io.Writer
}

func (c *copyTestConn) Read(p []byte) (int, error)     { return c.reader.Read(p) }
func (c *copyTestConn) Write(p []byte) (int, error)    { return c.writer.Write(p) }
func (*copyTestConn) SetReadDeadline(time.Time) error  { return nil }
func (*copyTestConn) SetWriteDeadline(time.Time) error { return nil }

func TestWebSocketCopyConcurrentIntegrity(t *testing.T) {
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Go(func() {
			for n := range 10 {
				payload := bytes.Repeat([]byte{byte(worker), byte(n)}, 32<<10)
				var dst bytes.Buffer
				written, err := copyWithLimits(&copyTestConn{writer: &dst},
					&copyTestConn{reader: bytes.NewReader(payload)}, int64(len(payload)), time.Minute)
				if err != nil || written != int64(len(payload)) || !bytes.Equal(dst.Bytes(), payload) {
					t.Errorf("corrupt copy for worker %d: bytes=%d err=%v", worker, written, err)
				}
			}
		})
	}
	wg.Wait()
}

type shortCopyWriter struct{ err error }

func (w shortCopyWriter) Write(p []byte) (int, error) { return len(p) / 2, w.err }

func TestWebSocketCopyCountsOnlyWrittenBytes(t *testing.T) {
	failure := errors.New("connection closed")
	for _, writeErr := range []error{nil, failure} {
		n, err := copyWithLimits(&copyTestConn{writer: shortCopyWriter{writeErr}},
			&copyTestConn{reader: bytes.NewReader([]byte("123456"))}, 6, time.Minute)
		want := writeErr
		if want == nil {
			want = io.ErrShortWrite
		}
		if n != 3 || !errors.Is(err, want) {
			t.Errorf("short write: bytes=%d err=%v, want 3 and %v", n, err, want)
		}
	}
}

func TestRelayWebSocket_UnidirectionalTrafficStaysAlive(t *testing.T) {
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	defer c2.Close()
	defer s2.Close()

	// Backend streams every 20ms for 240ms (> 100ms idleTimeout) while client stays silent.
	go func() {
		for range 12 {
			if _, err := s2.Write([]byte("ping")); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		s2.Close()
	}()

	var received atomic.Int64
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 64)
		for {
			n, err := c1.Read(buf)
			received.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()

	toBackend, toClient := relayWebSocket(s1, c2, 1<<20, 100*time.Millisecond)
	<-readDone

	if toBackend != 0 || toClient != 48 || received.Load() != 48 {
		t.Fatalf("unidirectional stream: toBackend=%d toClient=%d received=%d, want 0, 48, 48",
			toBackend, toClient, received.Load())
	}
}

func TestRelayWebSocket_IdleClosesBoth(t *testing.T) {
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	defer c2.Close()
	defer s2.Close()

	start := time.Now()
	relayWebSocket(s1, c2, 1<<20, 60*time.Millisecond)
	if elapsed := time.Since(start); elapsed < 40*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("idle close took %v", elapsed)
	}
}
