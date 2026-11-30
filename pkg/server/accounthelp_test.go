package server

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

func TestAccountKeyRefusal_Default(t *testing.T) {
	s := newTestServer(t)
	key := newTestKey(t).PublicKey()

	var banner *ssh.BannerError
	err := s.accountKeyRefusal(nil)
	if !errors.As(err, &banner) || !errors.Is(err, errAccountNeedsKey) {
		t.Fatalf("without keys: %v, want a BannerError wrapping errAccountNeedsKey", err)
	}
	if !strings.Contains(banner.Message, "ssh-keygen -t ed25519") {
		t.Errorf("without keys, the banner should say how to make one:\n%s", banner.Message)
	}

	err = s.accountKeyRefusal([]ssh.PublicKey{key})
	if !errors.As(err, &banner) || !errors.Is(err, errUnknownKey) {
		t.Fatalf("with an unknown key: %v, want a BannerError wrapping errUnknownKey", err)
	}
	if !strings.Contains(banner.Message, ssh.FingerprintSHA256(key)) {
		t.Errorf("the banner should name the refused key:\n%s", banner.Message)
	}
}

func TestAccountKeyRefusal_Help(t *testing.T) {
	s := newTestServer(t)
	key := newTestKey(t).PublicKey()
	var got []ssh.PublicKey
	s.SetAccountKeyHelp(func(offered []ssh.PublicKey) string {
		got = offered
		if len(offered) == 0 {
			return "" // keeps the default
		}
		return "custom help\r\n"
	})

	var banner *ssh.BannerError
	if err := s.accountKeyRefusal([]ssh.PublicKey{key}); !errors.As(err, &banner) || banner.Message != "custom help\r\n" {
		t.Errorf("accountKeyRefusal() = %v, want SetAccountKeyHelp's message", err)
	}
	if len(got) != 1 || ssh.FingerprintSHA256(got[0]) != ssh.FingerprintSHA256(key) {
		t.Errorf("SetAccountKeyHelp's func got %v, want the refused key", got)
	}
	if err := s.accountKeyRefusal(nil); !errors.As(err, &banner) || !strings.Contains(banner.Message, "ssh-keygen") {
		t.Errorf("when the func returns \"\", accountKeyRefusal() = %v, want the default help", err)
	}
}

// A real client connecting as the account user is told why it was refused:
// that it has no key, or which of its keys isn't registered. Only keys that
// belong to no account are passed on; one with an account gets in.
func TestAccountUserRefusalE2E(t *testing.T) {
	s := newTestServer(t)
	known, unknown := newTestKey(t), newTestKey(t)
	withAccounts(s, []ssh.Signer{known}, []*Account{{ID: "acct_known", Limits: proLimits}})
	var mu sync.Mutex
	var offered [][]ssh.PublicKey
	s.SetAccountKeyHelp(func(keys []ssh.PublicKey) string {
		mu.Lock()
		offered = append(offered, keys)
		mu.Unlock()
		if len(keys) == 0 {
			return "no key help\r\n"
		}
		return "unknown key help " + ssh.FingerprintSHA256(keys[0]) + "\r\n"
	})
	addr := serveSSH(t, s)

	dial := func(auth ...ssh.AuthMethod) (string, error) {
		t.Helper()
		var banners strings.Builder
		cfg := &ssh.ClientConfig{
			User: config.AccountSSHUser,
			Auth: append(auth, ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
				t.Error("the server asked a question; it should only refuse")
				return nil, nil
			})),
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			BannerCallback: func(msg string) error {
				banners.WriteString(msg)
				return nil
			},
		}
		c, err := ssh.Dial("tcp", addr, cfg)
		if err == nil {
			c.Close()
		}
		return banners.String(), err
	}

	if got, err := dial(); err == nil || !strings.Contains(got, "no key help") {
		t.Errorf("keyless client: err %v, banner %q; want refused with the no-key help", err, got)
	}
	if got, err := dial(ssh.PublicKeys(unknown)); err == nil || !strings.Contains(got, "unknown key help "+ssh.FingerprintSHA256(unknown.PublicKey())) {
		t.Errorf("unknown key: err %v, banner %q; want refused with help naming the key", err, got)
	}
	if got, err := dial(ssh.PublicKeys(unknown, known)); err != nil || got != "" {
		t.Errorf("a client with a registered key after an unknown one: err %v, banner %q; want in, with no help", err, got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(offered) != 2 || len(offered[0]) != 0 || len(offered[1]) != 1 {
		t.Errorf("SetAccountKeyHelp's func got %v, want no keys, then the unknown key", offered)
	}
}
