package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

func TestWarningToken(t *testing.T) {
	now := time.Now()
	token := warningToken("happy-tiger-abcdef01", false, "192.0.2.1", now)
	// Change the MAC's first character to a different one
	dot := strings.IndexByte(token, '.')
	swap := byte('A')
	if token[dot+1] == swap {
		swap = 'B'
	}
	tampered := token[:dot+1] + string(swap) + token[dot+2:]

	tests := []struct {
		name    string
		token   string
		sub     string
		stable  bool
		visitor string
		at      time.Time
		want    bool
	}{
		{"same tunnel and visitor", token, "happy-tiger-abcdef01", false, "192.0.2.1", now, true},
		{"just before it expires", token, "happy-tiger-abcdef01", false, "192.0.2.1", now.Add(warningTokenTTL - time.Second), true},
		{"expired", token, "happy-tiger-abcdef01", false, "192.0.2.1", now.Add(warningTokenTTL + 2*time.Second), false},
		{"another visitor", token, "happy-tiger-abcdef01", false, "198.51.100.7", now, false},
		{"another tunnel", token, "brave-fox-7c41e09b", false, "192.0.2.1", now, false},
		{"asks for the week cookie", token, "happy-tiger-abcdef01", true, "192.0.2.1", now, false},
		{"tampered", tampered, "happy-tiger-abcdef01", false, "192.0.2.1", now, false},
		{"later expiry", "zzzzzzz." + strings.SplitN(token, ".", 2)[1], "happy-tiger-abcdef01", false, "192.0.2.1", now, false},
		{"empty", "", "happy-tiger-abcdef01", false, "192.0.2.1", now, false},
		{"no dot", "abc", "happy-tiger-abcdef01", false, "192.0.2.1", now, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validWarningToken(tt.token, tt.sub, tt.stable, tt.visitor, tt.at); got != tt.want {
				t.Errorf("validWarningToken() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLocalPath(t *testing.T) {
	tests := map[string]string{
		"/":                     "/",
		"/login?next=/home":     "/login?next=/home",
		"":                      "/",
		"//evil.example/x":      "/",
		"/\\evil.example":       "/",
		"https://evil.example/": "/",
		"login":                 "/",
		"javascript:alert(1)":   "/",
	}
	for in, want := range tests {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// A browser is sent to the warning page, continues with the token it was
// given, gets a cookie for the tunnel's host only and then reaches the app.
func TestServeHTTP_ContinueFromWarning(t *testing.T) {
	tt := startTestTunnel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	base := "https://" + tt.sub + "." + config.DefaultDomain

	get := func(target, remote string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		if remote != "" {
			req.RemoteAddr = remote
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		tt.srv.ServeHTTP(rec, req)
		return rec
	}
	tokenFrom := func(t *testing.T, loc string) string {
		t.Helper()
		_, query, ok := strings.Cut(loc, "#/warning?")
		if !ok {
			t.Fatalf("Location = %q, want the warning page", loc)
		}
		v, err := url.ParseQuery(query)
		if err != nil || v.Get("t") == "" {
			t.Fatalf("warning Location %q has no token", loc)
		}
		return v.Get("t")
	}

	rec := get(base+"/dashboard?tab=1", "", nil)
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("first visit got status %d, want %d", rec.Code, http.StatusTemporaryRedirect)
	}
	token := tokenFrom(t, rec.Header().Get("Location"))
	continueURL := base + warningContinuePath + "?t=" + url.QueryEscape(token) + "&to=" + url.QueryEscape("/dashboard?tab=1")

	t.Run("another visitor can't use the token", func(t *testing.T) {
		rec := get(continueURL, "198.51.100.7:1234", nil)
		if rec.Code != http.StatusTemporaryRedirect || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("got status %d with cookies %v, want the warning page again and no cookie", rec.Code, rec.Result().Cookies())
		}
		if !strings.Contains(rec.Header().Get("Location"), url.QueryEscape(base+"/dashboard?tab=1")) {
			t.Errorf("Location = %q, want the warning page for the original page", rec.Header().Get("Location"))
		}
	})

	t.Run("a forged token shows the warning again", func(t *testing.T) {
		rec := get(base+warningContinuePath+"?t=0.AAAA&to=/", "", nil)
		if rec.Code != http.StatusTemporaryRedirect || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("got status %d with cookies %v, want the warning page again and no cookie", rec.Code, rec.Result().Cookies())
		}
	})

	t.Run("an outside redirect is dropped", func(t *testing.T) {
		rec := get(base+warningContinuePath+"?t="+url.QueryEscape(token)+"&to="+url.QueryEscape("//evil.example/"), "", nil)
		if loc := rec.Header().Get("Location"); loc != "/" {
			t.Errorf("Location = %q, want /", loc)
		}
	})

	rec = get(continueURL, "", nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("continue got status %d, want %d", rec.Code, http.StatusSeeOther)
	}
	if loc := rec.Header().Get("Location"); loc != "/dashboard?tab=1" {
		t.Errorf("Location = %q, want /dashboard?tab=1", loc)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("continue set cookies %v, want one", cookies)
	}
	c := cookies[0]
	if c.Name != config.WarningCookieName+"_"+tt.sub || c.Value != "1" || c.MaxAge != config.WarningCookieMaxAge {
		t.Errorf("cookie = %s=%s max-age %d, want the day cookie for the tunnel", c.Name, c.Value, c.MaxAge)
	}
	if c.Domain != "" {
		t.Errorf("cookie Domain = %q, want none (host-only)", c.Domain)
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteNoneMode {
		t.Errorf("cookie Secure=%v HttpOnly=%v SameSite=%v, want Secure, HttpOnly, SameSite=None", c.Secure, c.HttpOnly, c.SameSite)
	}

	if rec := get(base+"/dashboard?tab=1", "", c); rec.Code != http.StatusOK {
		t.Errorf("visit with the new cookie got status %d, want %d", rec.Code, http.StatusOK)
	}
}

// Stable tunnels remember the visitor for a week
func TestServeHTTP_ContinueFromWarningStable(t *testing.T) {
	tt := startTestTunnel(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tt.srv.GetTunnel(tt.sub).Stable = true
	base := "https://" + tt.sub + "." + config.DefaultDomain

	token := warningToken(tt.sub, true, "192.0.2.1", time.Now())
	req := httptest.NewRequest(http.MethodGet, base+warningContinuePath+"?t="+url.QueryEscape(token)+"&to=/", nil)
	rec := httptest.NewRecorder()
	tt.srv.ServeHTTP(rec, req)

	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("got status %d with cookies %v, want a redirect with one cookie", rec.Code, cookies)
	}
	if cookies[0].Value != config.WarningCookieStable || cookies[0].MaxAge != config.WarningCookieStableMaxAge {
		t.Errorf("cookie = %s max-age %d, want the week cookie", cookies[0].Value, cookies[0].MaxAge)
	}
}
