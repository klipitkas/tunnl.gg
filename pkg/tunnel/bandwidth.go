package tunnel

// BandwidthSink receives concurrent increments on the proxy path and must
// not block on I/O. A nonzero status marks response headers or a WebSocket
// relay start (101). On those events ranged indicates a Range request.
// Data events use status zero and report bytes in one direction. Class is
// a fixed response category, "upload" or "websocket".
type BandwidthSink = func(class string, in, out int64, status int, ranged bool)
