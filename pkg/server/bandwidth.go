package server

import (
	"net"
	"strings"

	"github.com/klipitkas/tunnl.gg/pkg/tunnel"
)

// SetBandwidthSink installs an optional per-tunnel observer before serving.
// The factory runs during registration under the server lock. It must return
// promptly without calling back into Server. Owner is the primary transfer
// key (account, stable key, or IP prefix), never both key and IP.
func (s *Server) SetBandwidthSink(factory func(subdomain, owner string) tunnel.BandwidthSink) {
	s.bandwidth = factory
}

// Never retain arbitrary header values or infer a type from a URL.
func responseClass(header string) string {
	raw, _, _ := strings.Cut(header, ";")
	switch typ := strings.ToLower(strings.TrimSpace(raw)); typ {
	case "application/vnd.apple.mpegurl", "application/x-mpegurl", "application/mpegurl", "audio/mpegurl", "audio/x-mpegurl", "application/dash+xml":
		return "playlist"
	case "video/mp2t", "video/iso.segment", "audio/iso.segment", "application/mp4":
		return "segment"
	case "text/event-stream":
		return "events"
	case "application/zip", "application/gzip", "application/x-gzip", "application/x-tar", "application/x-7z-compressed", "application/vnd.rar":
		return "archive"
	case "application/octet-stream":
		return "binary"
	case "application/json":
		return "json"
	case "application/javascript":
		return "text"
	default:
		if strings.HasSuffix(typ, "+json") {
			return "json"
		}
		major, _, ok := strings.Cut(typ, "/")
		if ok {
			switch major {
			case "image":
				return "image"
			case "video":
				return "video"
			case "audio":
				return "audio"
			case "text":
				return "text"
			}
		}
		return "other"
	}
}

// Observe writes in each direction so open relays contribute immediately.
type bandwidthConn struct {
	net.Conn
	sink  tunnel.BandwidthSink
	toApp bool
}

func (c bandwidthConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		if c.toApp {
			c.sink("websocket", int64(n), 0, 0, false)
		} else {
			c.sink("websocket", 0, int64(n), 0, false)
		}
	}
	return n, err
}
