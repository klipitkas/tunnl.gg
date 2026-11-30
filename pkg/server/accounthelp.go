package server

import (
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/klipitkas/tunnl.gg/pkg/config"
)

// SetAccountKeyHelp sets what a client that connects as the account user
// without a key that belongs to an account sees before it's refused, instead
// of only "Permission denied". offered are the keys it offered that belong
// to no account, in the order it offered them, or none if it had no key.
// help returns the message, with \r\n line endings, or "" for the default.
// Set it before serving.
func (s *Server) SetAccountKeyHelp(help func(offered []ssh.PublicKey) string) {
	s.accountKeyHelp = help
}

// handshake is what one SSH handshake learns while the client tries to
// authenticate.
type handshake struct {
	s       *Server
	refused []ssh.PublicKey // keys the account user offered that belong to no account
}

// handshakeConfig is the server's SSH config with callbacks for one
// handshake, so it can tell a client which of its keys were refused.
func (s *Server) handshakeConfig() *ssh.ServerConfig {
	h := &handshake{s: s}
	cfg := *s.sshConfig
	cfg.PublicKeyCallback = h.authPublicKey
	cfg.KeyboardInteractiveCallback = h.authNoKey
	return &cfg
}

func (h *handshake) authPublicKey(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	perms, err := h.s.authPublicKey(conn, key)
	if errors.Is(err, errUnknownKey) && len(h.refused) < maxRefusedKeys {
		h.refused = append(h.refused, key)
	}
	return perms, err
}

// maxRefusedKeys caps the keys a handshake remembers. Clients give up after
// a few (OpenSSH's server allows 6), and the help only needs the first.
const maxRefusedKeys = 8

// authNoKey is reached once none of the client's keys worked, if any:
// see Server.authNoKey.
func (h *handshake) authNoKey(conn ssh.ConnMetadata, _ ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	return nil, h.s.noKeyRefusal(conn, h.refused)
}

// accountKeyRefusal tells a client connecting as the account user why it
// was refused: it had no key, or offered (non-empty) keys that belong to no
// account.
func (s *Server) accountKeyRefusal(offered []ssh.PublicKey) error {
	cause := errAccountNeedsKey
	if len(offered) > 0 {
		cause = errUnknownKey
	}
	var msg string
	if s.accountKeyHelp != nil {
		msg = s.accountKeyHelp(offered)
	}
	if msg == "" {
		msg = defaultAccountKeyHelp(s.domain, offered)
	}
	return &ssh.BannerError{Err: cause, Message: msg}
}

// defaultAccountKeyHelp is the refusal a server without SetAccountKeyHelp
// shows the account user.
func defaultAccountKeyHelp(domain string, offered []ssh.PublicKey) string {
	user := config.AccountSSHUser + "@"
	if len(offered) == 0 {
		return "\r\n  " + domain + ": " + user + " needs an SSH key registered to your account, but your\r\n" +
			"  SSH client has no key to offer. Create one, add it to your account,\r\n" +
			"  then connect again:\r\n\r\n" +
			"    ssh-keygen -t ed25519\r\n\r\n"
	}
	msg := "\r\n  " + domain + ": " + user + " needs an SSH key registered to your account, and this\r\n" +
		"  one isn't:\r\n\r\n" +
		"    " + offered[0].Type() + " " + ssh.FingerprintSHA256(offered[0]) + "\r\n\r\n" +
		"  Add it to your account, then connect again.\r\n"
	if len(offered) > 1 {
		msg += "  Your client offered other keys too; none is registered either.\r\n"
	}
	return msg + "\r\n"
}
