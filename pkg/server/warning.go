package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

// The warning page lives on the main domain, so it can't set a cookie that
// only the tunnel's host receives, and a cookie for the whole domain stops
// working once the domain is a public suffix. Instead the warning redirect
// carries a token, the page sends the visitor back to warningContinuePath on
// the tunnel with it, and the tunnel sets its own host-only cookie.
//
// The token is bound to the tunnel and the visitor's address and expires
// quickly. Otherwise whoever runs a tunnel could fetch one and link victims
// straight past the warning.
const (
	warningContinuePath = "/.tunnl/continue"
	warningTokenTTL     = 10 * time.Minute
)

// Random per process: a restart only makes pending tokens show the warning again
var warningKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("warning token key: " + err.Error())
	}
	return key
}()

func warningMAC(sub string, stable bool, visitor string, exp int64) string {
	mac := hmac.New(sha256.New, warningKey)
	fmt.Fprintf(mac, "%s\x00%t\x00%s\x00%d", sub, stable, visitor, exp)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// warningToken lets visitor continue to sub from the warning page until it expires.
func warningToken(sub string, stable bool, visitor string, now time.Time) string {
	exp := now.Add(warningTokenTTL).Unix()
	return strconv.FormatInt(exp, 36) + "." + warningMAC(sub, stable, visitor, exp)
}

func validWarningToken(token, sub string, stable bool, visitor string, now time.Time) bool {
	expPart, mac, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expPart, 36, 64)
	if err != nil || now.Unix() > exp || exp > now.Add(warningTokenTTL).Unix() {
		return false
	}
	return hmac.Equal([]byte(mac), []byte(warningMAC(sub, stable, visitor, exp)))
}

// localPath keeps only a path on this host, so the continue link can't
// send the visitor to another site.
func localPath(to string) string {
	if !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") || strings.HasPrefix(to, "/\\") {
		return "/"
	}
	if u, err := url.Parse(to); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return to
}

// continueFromWarning answers warningContinuePath: with a valid token it
// remembers that the visitor accepted the warning and sends them on to the
// page they asked for; otherwise it shows the warning again.
func (s *Server) continueFromWarning(w http.ResponseWriter, r *http.Request, sub string, stable bool, visitor string) {
	to := localPath(r.URL.Query().Get("to"))
	if !validWarningToken(r.URL.Query().Get("t"), sub, stable, visitor, time.Now()) {
		again := r.Clone(r.Context())
		if u, err := url.Parse(to); err == nil {
			again.URL = u
		}
		s.redirectToWarningPage(w, again, sub, stable, visitor)
		return
	}
	setSecurityHeaders(w)
	value, maxAge := "1", config.WarningCookieMaxAge
	if stable {
		value, maxAge = config.WarningCookieStable, config.WarningCookieStableMaxAge
	}
	// SameSite=None so the cookie also comes with cross-site form posts,
	// such as Sign in with Apple's callback. No Domain: only this tunnel gets it.
	http.SetCookie(w, &http.Cookie{
		Name:     config.WarningCookieName + "_" + sub,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteNoneMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, to, http.StatusSeeOther)
}
