package server

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

func TestRefusalLog(t *testing.T) {
	var out bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(prev) })
	lines := func() []string {
		t.Helper()
		s := strings.TrimSpace(out.String())
		out.Reset()
		if s == "" {
			return nil
		}
		return strings.Split(s, "\n")
	}

	var r refusalLog
	start := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)

	// A key retrying every 2 seconds is logged once
	for i := range 60 {
		r.refused("192.0.2.1", "SHA256:aaa", start.Add(time.Duration(i)*2*time.Second))
	}
	got := lines()
	if len(got) != 1 || !strings.Contains(got[0], "192.0.2.1") || !strings.Contains(got[0], "SHA256:aaa") {
		t.Fatalf("60 refusals of one key logged %q, want one line naming its IP and key", got)
	}
	// Another key is logged on its own
	r.refused("192.0.2.2", "SHA256:bbb", start.Add(2*time.Minute))
	if got := lines(); len(got) != 1 || !strings.Contains(got[0], "SHA256:bbb") {
		t.Fatalf("a second key logged %q, want one line for it", got)
	}

	// The first refusal after the period sums it up; the known key stays quiet
	r.refused("192.0.2.1", "SHA256:aaa", start.Add(10*time.Minute))
	got = lines()
	if len(got) != 1 || !strings.Contains(got[0], "refused 61 connections from 2 keys and 2 IPs between 14:00 and 14:10 UTC") {
		t.Fatalf("after 10 minutes logged %q, want the summary of the first period only", got)
	}

	// A day later the key is logged again
	r.refused("192.0.2.1", "SHA256:aaa", start.Add(24*time.Hour+10*time.Minute))
	got = lines()
	if len(got) != 2 || !strings.Contains(got[0], "refused 1 connections") || !strings.Contains(got[1], "SHA256:aaa") {
		t.Fatalf("a day later logged %q, want the summary and the key again", got)
	}

	if n := r.total.Load(); n != 63 {
		t.Errorf("total = %d, want 63", n)
	}
}
