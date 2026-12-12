package server

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

func TestE2E_SessionOffers(t *testing.T) {
	s := newTestServer(t)
	limits := s.FreeLimits()
	limits.UpgradeNote, limits.SignupNote = "legacy upgrade", "free signup"
	s.SetFreeLimits(limits)
	s.SetSessionOffers("random offer", "stable offer")
	addr := serveSSH(t, s)
	backend := echoBackend("ok")
	json := openTunnelCommand(t, s, addr, anonymousClient(), backend, "output=json")
	if !strings.Contains(json.sessionText(), "legacy upgrade") || strings.Contains(json.sessionText(), "random offer") {
		t.Fatal(json.sessionText())
	}
	json.client.Close()
	first := openTunnel(t, s, addr, anonymousClient(), backend)
	if out := first.sessionText(); !strings.Contains(out, "random offer") || strings.Contains(out, "legacy upgrade") || strings.Contains(out, "free signup") {
		t.Fatal(out)
	}
	first.client.Close()
	next := openTunnel(t, s, addr, anonymousClient(), backend)
	if out := next.sessionText(); strings.Contains(out, "random offer") || !strings.Contains(out, "free signup") {
		t.Fatal(out)
	}
	next.client.Close()
	keyed := openTunnel(t, s, addr, stableClient(newTestKey(t)), backend)
	if out := keyed.sessionText(); !strings.Contains(out, "stable offer") {
		t.Fatal(out)
	}
}

func TestSessionOfferCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Server{}
		s.SetSessionOffers("random", "stable")
		free := config.Limits{UpgradeNote: "original", SignupNote: "signup"}
		if got := s.offers.banner(free, true, "", "claim key", "a"); got.SignupNote != "claim key" || got.UpgradeNote != "" {
			t.Fatal(got)
		}
		if got := s.offers.banner(free, false, "name taken", "signup", "a"); got.UpgradeNote != "" {
			t.Fatal(got)
		}
		if got := s.offers.banner(config.Limits{}, true, "", "", "a"); got.UpgradeNote != "" {
			t.Fatal(got)
		}
		check := func(want string) {
			t.Helper()
			if got := s.offers.banner(free, true, "", "signup", "a").UpgradeNote; got != want {
				t.Fatalf("offer = %q, want %q", got, want)
			}
		}
		check("stable")
		time.Sleep(23 * time.Hour)
		check("")
		time.Sleep(time.Hour + time.Second)
		check("stable")
	})
}
