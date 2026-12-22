package server

import (
	"context"
	"io"
	"strconv"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
	"github.com/klipitkas/tunnl.gg/pkg/tunnel"
)

// pacedReadsPerSecond is how often a slowed response body is read, so it
// arrives evenly and each wait stays far below the proxy's idle timeout.
const pacedReadsPerSecond = 8

// pacedBody reads a response body at full speed up to after bytes and the
// rest at rate bytes a second, for Limits.FullSpeedBytes. Unused speed isn't
// saved up: a body that comes slower than rate never goes faster later.
type pacedBody struct {
	io.ReadCloser
	ctx         context.Context // the request's: ends a wait when the visitor leaves
	after, rate int64
	read        int64
	next        time.Time // when the next slowed read may start
	slowed      bool      // some of the body went at rate
	onSlow      func()    // called once, when the body is first slowed
}

func (b *pacedBody) Read(p []byte) (int, error) {
	if left := b.after - b.read; left > 0 {
		if int64(len(p)) > left {
			p = p[:left]
		}
		n, err := b.ReadCloser.Read(p)
		b.read += int64(n)
		return n, err
	}
	if wait := time.Until(b.next); wait > 0 {
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-b.ctx.Done():
			timer.Stop()
			return 0, b.ctx.Err()
		}
	}
	if chunk := max(b.rate/pacedReadsPerSecond, 1); int64(len(p)) > chunk {
		p = p[:chunk]
	}
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.read += int64(n)
		if now := time.Now(); b.next.Before(now) {
			b.next = now
		}
		b.next = b.next.Add(time.Duration(n) * time.Second / time.Duration(b.rate))
		if !b.slowed {
			b.slowed = true
			if b.onSlow != nil {
				b.onSlow()
			}
		}
	}
	return n, err
}

// slowsResponses reports whether the limits slow large responses.
func slowsResponses(l config.Limits) bool {
	return l.FullSpeedBytes > 0 && l.SlowBytesPerSecond > 0
}

// noteSlowed counts a slowed response and tells the tunnel's owner about the
// first one.
func (s *Server) noteSlowed(tun *tunnel.Tunnel) {
	s.metrics.slowed.Add(1)
	if !tun.FirstSlowed() {
		return
	}
	if logger := tun.Logger(); logger != nil {
		msg := "A response passed " + formatSize(tun.Limits.FullSpeedBytes) + ", so the rest of it goes at " +
			formatSpeed(tun.Limits.SlowBytesPerSecond) + ". Smaller responses stay at full speed."
		if note := tun.Limits.SpeedNote; note != "" {
			msg += " " + note
		}
		logger.Notice(msg)
	}
}

// slowedNote marks a slowed response in the tunnel owner's request log.
func slowedNote(l config.Limits) string {
	return "slowed to " + formatSpeed(l.SlowBytesPerSecond) + " after " + formatSize(l.FullSpeedBytes)
}

// formatSize writes whole megabytes as "4 MB", like the documented limits.
func formatSize(b int64) string {
	if b > 0 && b < 1<<30 && b%(1<<20) == 0 {
		return strconv.FormatInt(b>>20, 10) + " MB"
	}
	return formatLimit(b)
}

// formatSpeed writes bytes a second as a line speed, e.g. "1 Mbit/s".
func formatSpeed(bytesPerSecond int64) string {
	bits := float64(bytesPerSecond) * 8
	if bits >= 1e6 {
		return strconv.FormatFloat(bits/1e6, 'f', -1, 64) + " Mbit/s"
	}
	return strconv.FormatFloat(bits/1e3, 'f', -1, 64) + " kbit/s"
}

// speedLimit returns the limits with the response speed fields cleared
// unless both are set, for showing them only when they apply.
func speedLimit(l config.Limits) config.Limits {
	if !slowsResponses(l) {
		l.FullSpeedBytes, l.SlowBytesPerSecond = 0, 0
	}
	return l
}
