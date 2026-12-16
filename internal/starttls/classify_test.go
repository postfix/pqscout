package starttls

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/starttls/retry"
)

// proto describes the scripted server side of one STARTTLS protocol.
type protoScript struct {
	proto    model.Protocol
	greeting string // "" for LDAP (the client speaks first)
	okReply  string // accepts the upgrade
	noReply  string // permanent refusal (5xx / NO / -ERR / resultCode)
	tempBody string // temporary refusal: 4xx or untagged BYE ("" = protocol has none)
	byeGreet string // 421 / BYE greeting ("" = protocol has none)
	wrong    string // banner of an unrelated service
	cmds     int    // client lines read before the STARTTLS reply (SMTP reads EHLO first)
}

func ldapReply(code byte, diag string) string {
	ext := append([]byte{0x0a, 0x01, code, 0x04, 0x00, 0x04, byte(len(diag))}, diag...)
	app := append([]byte{0x78, byte(len(ext))}, ext...)
	body := append([]byte{0x02, 0x01, 0x01}, app...)
	return string(append([]byte{0x30, byte(len(body))}, body...))
}

var scripts = []protoScript{
	{model.ProtocolSMTP, "220 mx ESMTP\r\n", "220 2.0.0 Ready\r\n", "502 5.5.1 no\r\n", "454 4.7.0 try later\r\n", "421 too many\r\n", "SSH-2.0-OpenSSH_9.6\r\n", 2},
	{model.ProtocolIMAP, "* OK ready\r\n", "a001 OK Begin TLS\r\n", "a001 NO nope\r\n", "* BYE shutting down\r\n", "* BYE too many\r\n", "HTTP/1.1 400 Bad Request\r\n", 1},
	{model.ProtocolPOP3, "+OK ready\r\n", "+OK Begin TLS\r\n", "-ERR no\r\n", "", "", "SSH-2.0-OpenSSH_9.6\r\n", 1},
	{model.ProtocolFTP, "220 ftp ready\r\n", "234 AUTH TLS ok\r\n", "534 no\r\n", "431 busy\r\n", "421 too many\r\n", "SSH-2.0-OpenSSH_9.6\r\n", 1},
	{model.ProtocolLDAP, "", ldapReply(0, ""), ldapReply(2, "unsupported"), "", "", "HTTP/1.1 400 Bad Request\r\n\r\n", 0},
}

// serve runs the script: banner, then each client line (EHLO included) answered, then reply.
func (s protoScript) serve(banner, reply string, closeBeforeReply bool) func(net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		if s.proto == model.ProtocolLDAP {
			if banner != "" || reply == "" && closeBeforeReply {
				io.WriteString(c, banner)
				if closeBeforeReply {
					return
				}
			}
			io.CopyN(io.Discard, r, 31)
			io.WriteString(c, reply)
			return
		}
		io.WriteString(c, banner)
		if banner != s.greeting {
			return
		}
		for i := 0; i < s.cmds; i++ {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			if s.proto == model.ProtocolSMTP && i == 0 {
				io.WriteString(c, "250-mx\r\n250 STARTTLS\r\n")
			}
		}
		if closeBeforeReply {
			return
		}
		io.WriteString(c, reply)
	}
}

func classifyRun(t *testing.T, s protoScript, h func(net.Conn)) Result {
	t.Helper()
	conn, cleanup := startTCPMock(t, h)
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return Classify(Upgrade(ctx, conn, s.proto, ""))
}

func TestClassifyGreetingOKContinues(t *testing.T) {
	for _, s := range scripts {
		t.Run(string(s.proto), func(t *testing.T) {
			if r := classifyRun(t, s, s.serve(s.greeting, s.okReply, false)); r.Status != model.StatusOK {
				t.Fatalf("result = %+v, want ok", r)
			}
		})
	}
}

func TestClassifyGreeting421OrBYEIsThrottled(t *testing.T) {
	for _, s := range scripts {
		if s.byeGreet == "" {
			continue
		}
		t.Run(string(s.proto), func(t *testing.T) {
			r := classifyRun(t, s, s.serve(s.byeGreet, "", true))
			if r.Status != model.StatusThrottled || r.Throttle != model.ThrottleBye421 || r.Reason != "" {
				t.Fatalf("result = %+v, want throttled with 421_bye evidence", r)
			}
		})
	}
}

func TestClassifyNoBannerEOFIsClosedByPeer(t *testing.T) {
	for _, s := range scripts {
		t.Run(string(s.proto), func(t *testing.T) {
			r := classifyRun(t, s, s.serve("", "", true))
			if r.Status != model.StatusClosedByPeer || r.Reason != model.ReasonClosedByPeer || r.Throttle != "" {
				t.Fatalf("result = %+v, want closed_by_peer without throttle evidence", r)
			}
		})
	}
}

func TestClassifyEOFAfterSTARTTLSCommandIsClosedByPeer(t *testing.T) {
	for _, s := range scripts {
		t.Run(string(s.proto), func(t *testing.T) {
			r := classifyRun(t, s, s.serve(s.greeting, "", true))
			if r.Status != model.StatusClosedByPeer || r.Throttle != "" {
				t.Fatalf("result = %+v, want closed_by_peer", r)
			}
		})
	}
}

func TestClassifySTARTTLSRefusedPermanentlyIsUnsupported(t *testing.T) {
	for _, s := range scripts {
		t.Run(string(s.proto), func(t *testing.T) {
			r := classifyRun(t, s, s.serve(s.greeting, s.noReply, false))
			if r.Status != model.StatusUnsupported || r.Reason != model.ReasonUnsupported {
				t.Fatalf("result = %+v, want unsupported", r)
			}
		})
	}
}

func TestClassifySMTPSTARTTLSAbsentFromEHLOIsUnsupported(t *testing.T) {
	conn, cleanup := startTCPMock(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		io.WriteString(c, "220 mx\r\n")
		r.ReadString('\n')
		io.WriteString(c, "250 PIPELINING\r\n")
	})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if r := Classify(Upgrade(ctx, conn, model.ProtocolSMTP, "")); r.Status != model.StatusUnsupported || r.Reason != model.ReasonUnsupported {
		t.Fatalf("result = %+v, want unsupported", r)
	}
}

func TestClassifySTARTTLS4xxIsThrottled(t *testing.T) {
	for _, s := range scripts {
		if s.tempBody == "" {
			continue
		}
		t.Run(string(s.proto), func(t *testing.T) {
			r := classifyRun(t, s, s.serve(s.greeting, s.tempBody, false))
			want := model.ThrottleStartTLS4xx
			if s.proto == model.ProtocolIMAP {
				want = model.ThrottleBye421 // untagged BYE
			}
			if r.Status != model.StatusThrottled || r.Throttle != want {
				t.Fatalf("result = %+v, want throttled/%s", r, want)
			}
		})
	}
}

func TestClassifyWrongServiceBannerIsUnsupportedNeverError(t *testing.T) {
	for _, s := range scripts {
		t.Run(string(s.proto), func(t *testing.T) {
			r := classifyRun(t, s, s.serve(s.wrong, "", true))
			if r.Status != model.StatusUnsupported || r.Reason != model.ReasonUnsupportedService {
				t.Fatalf("result = %+v, want unsupported/unsupported_service", r)
			}
		})
	}
}

func TestClassifyTimeoutAndInternalFailure(t *testing.T) {
	hold := make(chan struct{})
	conn, cleanup := startTCPMock(t, func(net.Conn) { <-hold })
	defer func() { close(hold); cleanup() }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if r := Classify(Upgrade(ctx, conn, model.ProtocolSMTP, "")); r.Status != model.StatusTimeout || r.Reason != model.ReasonIOTimeout {
		t.Fatalf("tarpit result = %+v, want timeout/io_timeout", r)
	}
	if r := Classify(errors.New("internal")); r.Status != model.StatusError || r.Reason != model.ReasonProbeError {
		t.Fatalf("internal result = %+v, want error", r)
	}
}

func TestClassifyResetDuringGreetingIsClosedByPeer(t *testing.T) {
	r := Classify(fmt.Errorf("read: %w", syscall.ECONNRESET))
	_ = r
	conn, cleanup := startTCPMock(t, func(c net.Conn) {
		c.(*net.TCPConn).SetLinger(0) // RST on close
	})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if r := Classify(Upgrade(ctx, conn, model.ProtocolFTP, "")); r.Status != model.StatusClosedByPeer {
		t.Fatalf("result = %+v, want closed_by_peer", r)
	}
}

func TestClassifyHandshakeAfterUpgradeIsRejected(t *testing.T) {
	r := ClassifyHandshake(&net.OpError{Op: "remote error", Err: tls.AlertError(40)})
	if r.Status != model.StatusRejected || r.Reason != model.ReasonTLSAlert || !strings.Contains(r.Evidence, "40") {
		t.Fatalf("alert result = %+v", r)
	}
	r = ClassifyHandshake(errors.New("tls: first record does not look like a TLS handshake"))
	if r.Status != model.StatusRejected || r.Reason != model.ReasonHandshakeRejectedUnknownCause {
		t.Fatalf("garbage result = %+v", r)
	}
	if r = ClassifyHandshake(io.EOF); r.Status != model.StatusClosedByPeer {
		t.Fatalf("EOF result = %+v, want closed_by_peer", r)
	}
}

func TestProbeUpgradeRetriesBannerCloseOnFreshConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conns := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns++
			if conns == 1 {
				c.Close() // banner-less close
				continue
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				io.WriteString(c, "+OK ready\r\n")
				r.ReadString('\n')
				io.WriteString(c, "+OK go\r\n")
				io.Copy(io.Discard, r)
			}()
		}
	}()
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	var slept []time.Duration
	env := retry.Env{Base: time.Second, Sleep: func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, rec := ProbeUpgrade(ctx, env.NewSession(ctx), dial, model.ProtocolPOP3, "")
	if conn == nil {
		t.Fatalf("record = %+v, want an upgraded connection", rec)
	}
	conn.Close()
	if rec.Stage != model.StageStartTLS || rec.Status != model.StatusOK || rec.Throttle != model.ThrottleRepeatSucceeded ||
		!strings.Contains(rec.Evidence, "retries=1") || len(slept) != 1 || slept[0] != retry.QuietGap {
		t.Fatalf("record = %+v slept=%v", rec, slept)
	}
}

func TestProbeUpgradeDoesNotRetryThrottleOrUnsupported(t *testing.T) {
	for name, banner := range map[string]string{"421": "421 busy\r\n", "garbage": "SSH-2.0-x\r\n"} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					io.WriteString(c, banner)
					c.Close()
				}
			}()
			dial := func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", ln.Addr().String())
			}
			slept := 0
			env := retry.Env{Base: time.Second, Sleep: func(context.Context, time.Duration) error { slept++; return nil }}
			ctx := context.Background()
			conn, rec := ProbeUpgrade(ctx, env.NewSession(ctx), dial, model.ProtocolSMTP, "")
			if conn != nil || slept != 0 {
				t.Fatalf("conn=%v slept=%d, want no retry", conn, slept)
			}
			wantStatus := map[string]model.ProbeStatus{"421": model.StatusThrottled, "garbage": model.StatusUnsupported}[name]
			if rec.Status != wantStatus || rec.Stage != model.StageStartTLS {
				t.Fatalf("record = %+v", rec)
			}
		})
	}
}
