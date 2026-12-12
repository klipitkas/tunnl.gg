package server

import (
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
	"github.com/klipitkas/tunnl.gg/pkg/tunnel"
)

type sessionOffers struct {
	random, stable string
	cooldown       *tunnel.KeyedRateLimiter
}

// SetSessionOffers replaces the recurring UpgradeNote in text banners with
// a URL-specific offer at most once per client per day on this server.
// Warnings and idle disconnects focus on reconnecting. Set before serving.
func (s *Server) SetSessionOffers(random, stable string) {
	s.offers = &sessionOffers{random, stable, tunnel.NewKeyedRateLimiter(1/(24*time.Hour).Seconds(), 1, 8192)}
}

func (o *sessionOffers) banner(limits config.Limits, stable bool, nameNote, keyNote, client string) config.Limits {
	signup := limits.SignupNote
	limits.SignupNote = keyNote
	if o == nil || limits.UpgradeNote == "" {
		return limits
	}
	limits.UpgradeNote = ""
	// A requested name or a key registration link takes precedence.
	if keyNote != signup || nameNote != "" {
		return limits
	}
	offer := o.random
	if stable {
		offer = o.stable
	}
	if offer != "" && o.cooldown.Allow(client) {
		limits.UpgradeNote = offer
		limits.SignupNote = ""
	}
	return limits
}
