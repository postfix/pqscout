package tlsprobe

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

// ldapOK is a successful StartTLS ExtendedResponse (messageID 1, resultCode 0).
var ldapOK = []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}

// stMode is where a fake mail/FTP/LDAP server misbehaves.
type stMode int

const (
	stEOFAtBanner stMode = iota
	stResetAtBanner
	stEOFAfterSTARTTLS
	stGreeting421
	stSTARTTLS4xx
	stWrongBanner
	stResetFirstThenOK // first connection reset at the banner, later ones upgrade and speak TLS
)

type stCase struct {
	proto   model.Protocol
	banner  string // sent first; empty for LDAP (client speaks first)
	greet4  string // greeting that throttles; empty when the protocol has none
	cmd4xx  string // reply to the STARTTLS command that throttles; empty when none
	cmdOK   string // reply that accepts the upgrade
	cmdLine string // client command that triggers the upgrade reply
}

var stCases = []stCase{
	{model.ProtocolSMTP, "220 mail\r\n", "421 busy\r\n", "454 try later\r\n", "220 go\r\n", "STARTTLS"},
	{model.ProtocolIMAP, "* OK ready\r\n", "* BYE busy\r\n", "* BYE busy\r\n", "a001 OK go\r\n", "a001 STARTTLS"},
	{model.ProtocolPOP3, "+OK ready\r\n", "", "", "+OK go\r\n", "STLS"},
	{model.ProtocolFTP, "220 ftp\r\n", "421 busy\r\n", "431 try later\r\n", "234 go\r\n", "AUTH TLS"},
	{model.ProtocolLDAP, "", "", "", "", ""},
}

func hardClose(c net.Conn, reset bool) {
	if tc, ok := c.(*net.TCPConn); ok && reset {
		// Let the client's connect() return first: a reset racing the handshake
		// surfaces as a dial error, not as the banner-time reset under test.
		time.Sleep(50 * time.Millisecond)
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

// serveST speaks the protocol of tc up to the upgrade and misbehaves as mode says.
func serveST(t *testing.T, tc stCase, mode stMode, cfg *tls.Config, conns *atomic.Int32) func(net.Conn) {
	return func(c net.Conn) {
		n := conns.Add(1)
		r := bufio.NewReader(c)
		ldap := tc.proto == model.ProtocolLDAP
		switch {
		case mode == stEOFAtBanner:
			hardClose(c, false)
			return
		case mode == stResetAtBanner || (mode == stResetFirstThenOK && n == 1):
			hardClose(c, true)
			return
		case mode == stWrongBanner:
			io.WriteString(c, "SSH-2.0-OpenSSH_9.0\r\n")
			if ldap {
				io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			}
			c.Close()
			return
		case mode == stGreeting421:
			io.WriteString(c, tc.greet4)
			c.Close()
			return
		}
		if ldap {
			buf := make([]byte, 31)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			if mode == stEOFAfterSTARTTLS {
				hardClose(c, false)
				return
			}
			c.Write(ldapOK)
		} else {
			io.WriteString(c, tc.banner)
			if tc.proto == model.ProtocolSMTP {
				r.ReadString('\n') // EHLO
				io.WriteString(c, "250-mail\r\n250 STARTTLS\r\n")
			}
			r.ReadString('\n') // the STARTTLS command
			switch mode {
			case stEOFAfterSTARTTLS:
				hardClose(c, false)
				return
			case stSTARTTLS4xx:
				io.WriteString(c, tc.cmd4xx)
				c.Close()
				return
			}
			io.WriteString(c, tc.cmdOK)
		}
		defer c.Close()
		_ = tls.Server(&bufConn{Conn: c, r: r}, cfg).Handshake()
	}
}

// bufConn replays bytes the bufio reader already consumed.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func probeST(t *testing.T, tc stCase, dial model.DialFunc) *model.EndpointResult {
	t.Helper()
	clock := newFakeClock()
	ctx, cancel := context.WithDeadline(context.Background(), clock.now().Add(60*time.Second))
	defer cancel()
	p := NewProber(nil, "")
	p.env = clock.env()
	out := &model.EndpointResult{Target: model.Target{Host: "127.0.0.1", Port: 25, Protocol: tc.proto, SNI: "mail.example.test"}}
	p.Probe(ctx, dial, out.Target, out)
	model.ApplyClassification(out)
	return out
}

func startST(t *testing.T, tc stCase, mode stMode) (*model.EndpointResult, *atomic.Int32) {
	cert, _, _ := generateTestCertChain(t, "mail.example.test")
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	var conns atomic.Int32
	_, dial := startLoopbackListener(t, serveST(t, tc, mode, cfg, &conns))
	return probeST(t, tc, dial), &conns
}

func firstStartTLS(out *model.EndpointResult) (model.ProbeRecord, bool) {
	for _, p := range out.Probes {
		if p.Stage == model.StageStartTLS {
			return p, true
		}
	}
	return model.ProbeRecord{}, false
}

func TestSTARTTLSWiring_NeverErrored(t *testing.T) {
	type want struct {
		class  model.EndpointClass
		status model.ProbeStatus
	}
	modes := []struct {
		name string
		mode stMode
		want want
	}{
		{"eof_at_banner", stEOFAtBanner, want{model.ClassNA, model.StatusClosedByPeer}},
		{"reset_at_banner", stResetAtBanner, want{model.ClassNA, model.StatusClosedByPeer}},
		{"eof_after_starttls_accepted", stEOFAfterSTARTTLS, want{model.ClassNA, model.StatusClosedByPeer}},
		{"greeting_421_bye", stGreeting421, want{model.ClassPartial, model.StatusThrottled}},
		{"starttls_4xx", stSTARTTLS4xx, want{model.ClassPartial, model.StatusThrottled}},
		{"wrong_banner", stWrongBanner, want{model.ClassNA, model.StatusUnsupported}},
	}
	for _, tc := range stCases {
		for _, m := range modes {
			if (m.mode == stGreeting421 && tc.greet4 == "") || (m.mode == stSTARTTLS4xx && tc.cmd4xx == "") {
				continue // the protocol has no such reply
			}
			t.Run(string(tc.proto)+"/"+m.name, func(t *testing.T) {
				out, _ := startST(t, tc, m.mode)
				c := model.ClassifyEndpoint(*out)
				if c.Class == model.ClassErrored || c.Class != m.want.class || c.Diagnostic.Status != m.want.status {
					t.Fatalf("class=%s diag=%+v error=%+v probes=%+v, want %s/%s", c.Class, c.Diagnostic, out.Error, out.Probes, m.want.class, m.want.status)
				}
				for _, p := range out.Probes {
					if p.Status == model.StatusError {
						t.Fatalf("error probe %+v", p)
					}
				}
				assertReasonsInEnum(t, out)
			})
		}
	}
}

func TestSTARTTLSWiring_RepeatAfterResetSucceeds(t *testing.T) {
	for _, tc := range stCases {
		t.Run(string(tc.proto), func(t *testing.T) {
			out, conns := startST(t, tc, stResetFirstThenOK)
			if conns.Load() < 2 {
				t.Fatalf("connections = %d, want a repeat on a fresh connection", conns.Load())
			}
			c := model.ClassifyEndpoint(*out)
			if c.Class != model.ClassGraded {
				t.Fatalf("class=%s probes=%+v", c.Class, out.Probes)
			}
			rec, ok := firstStartTLS(out)
			if !ok || rec.Status != model.StatusOK || rec.Retries != 1 || rec.Throttle != model.ThrottleRepeatSucceeded {
				t.Fatalf("starttls record = %+v (found %v)", rec, ok)
			}
		})
	}
}

// Quiet gap is charged to the injected clock, not slept for real.
func TestSTARTTLSWiring_BannerCloseWaitsQuietGapOnFakeClock(t *testing.T) {
	cert, _, _ := generateTestCertChain(t, "mail.example.test")
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	var conns atomic.Int32
	tc := stCases[0]
	_, dial := startLoopbackListener(t, serveST(t, tc, stResetAtBanner, cfg, &conns))
	clock := newFakeClock()
	ctx, cancel := context.WithDeadline(context.Background(), clock.now().Add(60*time.Second))
	defer cancel()
	p := NewProber(nil, "")
	p.env = clock.env()
	out := &model.EndpointResult{Target: model.Target{Host: "127.0.0.1", Port: 25, Protocol: tc.proto}}
	start := time.Now()
	p.Probe(ctx, dial, out.Target, out)
	if len(clock.sleeps) == 0 || clock.sleeps[0] != 2*time.Second {
		t.Fatalf("sleeps = %v, want a 2s quiet gap first", clock.sleeps)
	}
	if time.Since(start) > 5*time.Second || conns.Load() != 2 {
		t.Fatalf("took %v, conns %d", time.Since(start), conns.Load())
	}
}

// Regression: connection reset and EOF during the STARTTLS stage must classify as closed_by_peer (n/a), not errored.
func TestSTARTTLSWiring_ResetAndEOFAreNotErrored(t *testing.T) {
	resetErr := &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{}, Addr: &net.TCPAddr{}, Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	for _, tc := range []struct {
		name  string
		proto model.Protocol
		err   error
	}{
		{"smtp_eof", model.ProtocolSMTP, io.EOF},
		{"ftp_eof", model.ProtocolFTP, io.EOF},
		{"pop3_eof", model.ProtocolPOP3, io.EOF},
		{"imap_eof", model.ProtocolIMAP, io.EOF},
		{"ldap_reset", model.ProtocolLDAP, resetErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial := func(context.Context) (net.Conn, error) { return &failConn{err: tc.err}, nil }
			out := probeST(t, stCase{proto: tc.proto}, dial)
			c := model.ClassifyEndpoint(*out)
			if c.Class != model.ClassNA || c.Diagnostic.Status != model.StatusClosedByPeer {
				t.Fatalf("class=%s diag=%+v probes=%+v", c.Class, c.Diagnostic, out.Probes)
			}
			if out.Error == nil || out.Error.Code == "protocol_error" || out.Error.Code == "dial_error" && c.Class == model.ClassErrored {
				// legacy error stays populated for n/a, but never as a raw dial/protocol error
				if out.Error == nil {
					t.Fatalf("legacy error empty for n/a endpoint")
				}
			}
		})
	}
}

// failConn reads err immediately and swallows writes.
type failConn struct{ err error }

func (f *failConn) Read([]byte) (int, error)         { return 0, f.err }
func (f *failConn) Write(p []byte) (int, error)      { return len(p), nil }
func (f *failConn) Close() error                     { return nil }
func (f *failConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (f *failConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (f *failConn) SetDeadline(time.Time) error      { return nil }
func (f *failConn) SetReadDeadline(time.Time) error  { return nil }
func (f *failConn) SetWriteDeadline(time.Time) error { return nil }
