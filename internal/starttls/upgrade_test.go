package starttls

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

func startTCPMock(t *testing.T, handler func(net.Conn)) (net.Conn, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	// dialed gates the handler until the client's connect() has returned, so a
	// handler that closes with RST (SetLinger(0)) cannot reset the dial itself.
	dialed := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		<-dialed
		handler(c)
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		ln.Close()
		close(dialed)
		t.Fatalf("dial: %v", err)
	}
	close(dialed)
	cleanup := func() {
		client.Close()
		ln.Close()
		<-done
	}
	return client, cleanup
}

func TestSMTPUpgradeHappyPathAndMultiLine(t *testing.T) {
	tests := []struct {
		name         string
		ehloInput    string
		wantEHLOArg  string
	}{
		{
			name:        "default_fqdn_ehlo_host",
			ehloInput:   "",
			wantEHLOArg: "pqscout.local",
		},
		{
			name:        "custom_ehlo_host",
			ehloInput:   "scanner.example.com",
			wantEHLOArg: "scanner.example.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotEHLO string
			var gotSTARTTLS bool
			conn, cleanup := startTCPMock(t, func(s net.Conn) {
				r := bufio.NewReader(s)
				fmt.Fprint(s, "220-mx1.example.test ESMTP ready\r\n")
				fmt.Fprint(s, "220 mx1.example.test second line\r\n")

				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				gotEHLO = strings.TrimSpace(line)

				fmt.Fprint(s, "250-mx1.example.test Hello\r\n")
				fmt.Fprint(s, "250-PIPELINING\r\n")
				fmt.Fprint(s, "250-SIZE 52428800\r\n")
				fmt.Fprint(s, "250 STARTTLS\r\n")

				line, err = r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.EqualFold(strings.TrimSpace(line), "STARTTLS") {
					gotSTARTTLS = true
					fmt.Fprint(s, "220 2.0.0 Ready to start TLS\r\n")
				}
			})
			defer cleanup()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			if err := Upgrade(ctx, conn, model.ProtocolSMTP, tc.ehloInput); err != nil {
				t.Fatalf("Upgrade(SMTP) failed: %v", err)
			}
			wantCmd := "EHLO " + tc.wantEHLOArg
			if gotEHLO != wantCmd {
				t.Fatalf("EHLO command = %q, want %q", gotEHLO, wantCmd)
			}
			if !gotSTARTTLS {
				t.Fatalf("server did not receive STARTTLS command")
			}
		})
	}
}

func TestSMTPFailuresAndBounds(t *testing.T) {
	t.Run("missing_starttls_capability", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "220 mx.example.test ESMTP\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "250-mx.example.test\r\n")
			fmt.Fprint(s, "250 PIPELINING\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
		if !errors.Is(err, ErrSTARTTLSUnsupported) {
			t.Fatalf("err = %v, want ErrSTARTTLSUnsupported", err)
		}
	})

	t.Run("starttls_502_rejected", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "220 mx.example.test ESMTP\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "250 STARTTLS\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "502 5.5.1 Command not implemented\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
		if !errors.Is(err, ErrSTARTTLSUnsupported) {
			t.Fatalf("err = %v, want ErrSTARTTLSUnsupported", err)
		}
	})

	for _, code := range []string{"421", "454"} {
		t.Run("throttle_greeting_"+code, func(t *testing.T) {
			conn, cleanup := startTCPMock(t, func(s net.Conn) {
				fmt.Fprintf(s, "%s Too many connections\r\n", code)
			})
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
			if !errors.Is(err, ErrTransientThrottle) {
				t.Fatalf("err = %v, want ErrTransientThrottle", err)
			}
		})

		t.Run("throttle_starttls_"+code, func(t *testing.T) {
			conn, cleanup := startTCPMock(t, func(s net.Conn) {
				r := bufio.NewReader(s)
				fmt.Fprint(s, "220 mx.example.test ESMTP\r\n")
				_, _ = r.ReadString('\n')
				fmt.Fprint(s, "250 STARTTLS\r\n")
				_, _ = r.ReadString('\n')
				fmt.Fprintf(s, "%s 4.7.0 TLS not available due to temporary reason\r\n", code)
			})
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
			if !errors.Is(err, ErrTransientThrottle) {
				t.Fatalf("err = %v, want ErrTransientThrottle", err)
			}
		})
	}

	t.Run("mid_exchange_eof_reset", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "220 mx.example.test ESMTP\r\n")
			_, _ = r.ReadString('\n')
			// Close immediately after EHLO without replying.
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
		if !errors.Is(err, ErrClosedByPeer) {
			t.Fatalf("err = %v, want ErrClosedByPeer", err)
		}
	})

	t.Run("oversized_line_rejected", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			longText := strings.Repeat("A", 4100)
			fmt.Fprintf(s, "220 %s\r\n", longText)
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
		if err == nil {
			t.Fatalf("expected error for oversized line")
		}
		if errors.Is(err, ErrSTARTTLSUnsupported) || errors.Is(err, ErrTransientThrottle) {
			t.Fatalf("oversized line should return protocol error, got %v", err)
		}
	})

	t.Run("oversized_banner_lines_rejected", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			for i := 0; i < 65; i++ {
				fmt.Fprintf(s, "220-line %d\r\n", i)
			}
			fmt.Fprint(s, "220 final\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
		if err == nil {
			t.Fatalf("expected error for oversized banner")
		}
		if errors.Is(err, ErrSTARTTLSUnsupported) || errors.Is(err, ErrTransientThrottle) {
			t.Fatalf("oversized banner should return protocol error, got %v", err)
		}
	})

	t.Run("deadline_timeout", func(t *testing.T) {
		hold := make(chan struct{})
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			<-hold
		})
		defer func() {
			close(hold)
			cleanup()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
		if err == nil {
			t.Fatalf("expected timeout error")
		}
		if errors.Is(err, ErrTransientThrottle) || errors.Is(err, ErrSTARTTLSUnsupported) {
			t.Fatalf("timeout must not map to throttle/unsupported, got %v", err)
		}
		var netErr net.Error
		if !errors.Is(err, context.DeadlineExceeded) && (!errors.As(err, &netErr) || !netErr.Timeout()) {
			t.Fatalf("expected deadline/timeout error, got %v", err)
		}
	})
}

func TestIMAPUpgrade(t *testing.T) {
	t.Run("happy_path_with_untagged_lines", func(t *testing.T) {
		var gotCmd string
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready\r\n")
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			gotCmd = strings.TrimSpace(line)
			fmt.Fprint(s, "* OK notice 1\r\n")
			fmt.Fprint(s, "* CAPABILITY IMAP4rev1 STARTTLS\r\n")
			fmt.Fprint(s, "a001 OK Begin TLS negotiation now\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := Upgrade(ctx, conn, model.ProtocolIMAP, ""); err != nil {
			t.Fatalf("Upgrade(IMAP) failed: %v", err)
		}
		if gotCmd != "a001 STARTTLS" {
			t.Fatalf("cmd = %q, want %q", gotCmd, "a001 STARTTLS")
		}
	})

	for _, status := range []string{"NO", "BAD"} {
		t.Run("rejected_"+status, func(t *testing.T) {
			conn, cleanup := startTCPMock(t, func(s net.Conn) {
				r := bufio.NewReader(s)
				fmt.Fprint(s, "* OK IMAP4rev1 ready\r\n")
				_, _ = r.ReadString('\n')
				fmt.Fprint(s, "* OK info\r\n")
				fmt.Fprintf(s, "a001 %s STARTTLS unsupported\r\n", status)
			})
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := Upgrade(ctx, conn, model.ProtocolIMAP, "")
			if !errors.Is(err, ErrSTARTTLSUnsupported) {
				t.Fatalf("err = %v, want ErrSTARTTLSUnsupported", err)
			}
		})
	}

	t.Run("bye_throttle", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			fmt.Fprint(s, "* BYE Too many connections\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolIMAP, "")
		if !errors.Is(err, ErrTransientThrottle) {
			t.Fatalf("err = %v, want ErrTransientThrottle", err)
		}
	})

	t.Run("too_many_untagged_lines", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "* OK IMAP ready\r\n")
			_, _ = r.ReadString('\n')
			for i := 0; i < 65; i++ {
				fmt.Fprintf(s, "* OK line %d\r\n", i)
			}
			fmt.Fprint(s, "a001 OK Begin TLS\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolIMAP, "")
		if err == nil || !strings.Contains(err.Error(), "limit") {
			t.Fatalf("expected limit error for >64 untagged lines, got %v", err)
		}
	})
}

func TestPOP3Upgrade(t *testing.T) {
	t.Run("happy_path", func(t *testing.T) {
		var gotCmd string
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "+OK POP3 server ready\r\n")
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			gotCmd = strings.TrimSpace(line)
			fmt.Fprint(s, "+OK Begin TLS negotiation\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := Upgrade(ctx, conn, model.ProtocolPOP3, ""); err != nil {
			t.Fatalf("Upgrade(POP3) failed: %v", err)
		}
		if gotCmd != "STLS" {
			t.Fatalf("cmd = %q, want %q", gotCmd, "STLS")
		}
	})

	t.Run("stls_err_unsupported", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "+OK POP3 ready\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "-ERR STLS not supported\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolPOP3, "")
		if !errors.Is(err, ErrSTARTTLSUnsupported) {
			t.Fatalf("err = %v, want ErrSTARTTLSUnsupported", err)
		}
	})

	t.Run("mid_exchange_reset", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "+OK POP3 ready\r\n")
			_, _ = r.ReadString('\n')
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolPOP3, "")
		if !errors.Is(err, ErrClosedByPeer) {
			t.Fatalf("err = %v, want ErrClosedByPeer", err)
		}
	})
}

func TestFTPUpgrade(t *testing.T) {
	t.Run("happy_path_multiline_greeting", func(t *testing.T) {
		var gotCmd string
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "220-Welcome to FTP server\r\n")
			fmt.Fprint(s, "  authorized users only\r\n")
			fmt.Fprint(s, "220 Ready.\r\n")
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			gotCmd = strings.TrimSpace(line)
			fmt.Fprint(s, "234 Proceed with negotiation.\r\n")
		})
		defer cleanup()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := Upgrade(ctx, conn, model.ProtocolFTP, ""); err != nil {
			t.Fatalf("Upgrade(FTP) failed: %v", err)
		}
		if gotCmd != "AUTH TLS" {
			t.Fatalf("cmd = %q, want %q", gotCmd, "AUTH TLS")
		}
	})

	for _, code := range []string{"500", "502", "504", "534"} {
		t.Run("rejected_"+code, func(t *testing.T) {
			conn, cleanup := startTCPMock(t, func(s net.Conn) {
				r := bufio.NewReader(s)
				fmt.Fprint(s, "220 FTP ready\r\n")
				_, _ = r.ReadString('\n')
				fmt.Fprintf(s, "%s AUTH TLS unsupported\r\n", code)
			})
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := Upgrade(ctx, conn, model.ProtocolFTP, "")
			if !errors.Is(err, ErrSTARTTLSUnsupported) {
				t.Fatalf("err = %v, want ErrSTARTTLSUnsupported", err)
			}
		})
	}

	for _, code := range []string{"421", "431"} {
		t.Run("throttle_"+code, func(t *testing.T) {
			conn, cleanup := startTCPMock(t, func(s net.Conn) {
				r := bufio.NewReader(s)
				fmt.Fprint(s, "220 FTP ready\r\n")
				_, _ = r.ReadString('\n')
				fmt.Fprintf(s, "%s Service unavailable\r\n", code)
			})
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := Upgrade(ctx, conn, model.ProtocolFTP, "")
			if !errors.Is(err, ErrTransientThrottle) {
				t.Fatalf("err = %v, want ErrTransientThrottle", err)
			}
		})
	}
}

func TestLDAPUpgrade(t *testing.T) {
	wantReq := []byte{
		0x30, 0x1d, // SEQUENCE (29 bytes)
		0x02, 0x01, 0x01, // INTEGER 1 (messageID)
		0x77, 0x18, // [APPLICATION 23] ExtendedRequest (24 bytes)
		0x80, 0x16, // [0] requestName (22 bytes)
	}
	wantReq = append(wantReq, []byte("1.3.6.1.4.1.1466.20037")...)

	t.Run("happy_path_with_ber_long_form_length", func(t *testing.T) {
		var gotReq []byte
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, len(wantReq))
			if _, err := io.ReadFull(s, buf); err != nil {
				return
			}
			gotReq = buf
			// Use non-DER BER long-form lengths (0x84 00 00 00 xx) that strict DER rejects.
			extResp := []byte{
				0x0a, 0x01, 0x00, // ENUMERATED 0 (success)
				0x04, 0x00, // OCTET STRING matchedDN ""
				0x04, 0x00, // OCTET STRING diagnosticMessage ""
			}
			app24 := append([]byte{0x78, 0x84, 0x00, 0x00, 0x00, byte(len(extResp))}, extResp...)
			msgBody := append([]byte{0x02, 0x01, 0x01}, app24...)
			resp := append([]byte{0x30, 0x84, 0x00, 0x00, 0x00, byte(len(msgBody))}, msgBody...)
			_, _ = s.Write(resp)
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := Upgrade(ctx, conn, model.ProtocolLDAP, ""); err != nil {
			t.Fatalf("Upgrade(LDAP) failed: %v", err)
		}
		if !bytes.Equal(gotReq, wantReq) {
			t.Fatalf("LDAP request = %x, want %x", gotReq, wantReq)
		}
	})

	t.Run("nonzero_result_code_unsupported", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, len(wantReq))
			_, _ = io.ReadFull(s, buf)
			diag := []byte("unsupported extended operation")
			extResp := []byte{
				0x0a, 0x01, 0x02, // ENUMERATED 2 (protocolError)
				0x04, 0x00,
				0x04, byte(len(diag)),
			}
			extResp = append(extResp, diag...)
			app24 := append([]byte{0x78, byte(len(extResp))}, extResp...)
			msgBody := append([]byte{0x02, 0x01, 0x01}, app24...)
			resp := append([]byte{0x30, byte(len(msgBody))}, msgBody...)
			_, _ = s.Write(resp)
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolLDAP, "")
		if !errors.Is(err, ErrSTARTTLSUnsupported) {
			t.Fatalf("err = %v, want ErrSTARTTLSUnsupported", err)
		}
	})

	t.Run("malformed_ber_indefinite_length", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, len(wantReq))
			_, _ = io.ReadFull(s, buf)
			// Indefinite length 0x30 0x80 ... 0x00 0x00
			_, _ = s.Write([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00})
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolLDAP, "")
		if err == nil || errors.Is(err, ErrSTARTTLSUnsupported) || errors.Is(err, ErrTransientThrottle) {
			t.Fatalf("expected malformed BER protocol error, got %v", err)
		}
	})

	t.Run("malformed_ber_wrong_tag", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, len(wantReq))
			_, _ = io.ReadFull(s, buf)
			// Valid outer SEQUENCE + msgID=1, wrong op tag 0x61 instead of 0x78
			_, _ = s.Write([]byte{0x30, 0x08, 0x02, 0x01, 0x01, 0x61, 0x03, 0x0a, 0x01, 0x00})
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolLDAP, "")
		if err == nil || errors.Is(err, ErrSTARTTLSUnsupported) || errors.Is(err, ErrTransientThrottle) {
			t.Fatalf("expected malformed BER protocol error, got %v", err)
		}
	})

	t.Run("oversized_ber_cap_rejected", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, len(wantReq))
			_, _ = io.ReadFull(s, buf)
			// Outer SEQUENCE length = 70000 (0x00011170), exceeds 65536 byte cap.
			_, _ = s.Write([]byte{0x30, 0x84, 0x00, 0x01, 0x11, 0x70})
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolLDAP, "")
		if err == nil || !strings.Contains(err.Error(), "65536") {
			t.Fatalf("expected 65536-byte cap error, got %v", err)
		}
	})

	t.Run("mid_exchange_reset", func(t *testing.T) {
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, len(wantReq))
			_, _ = io.ReadFull(s, buf)
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := Upgrade(ctx, conn, model.ProtocolLDAP, "")
		if !errors.Is(err, ErrClosedByPeer) {
			t.Fatalf("err = %v, want ErrClosedByPeer", err)
		}
	})
}

func TestUnsupportedProtocolAndNilConn(t *testing.T) {
	if err := Upgrade(context.Background(), nil, model.ProtocolSMTP, ""); err == nil {
		t.Fatalf("expected error for nil conn")
	}
	conn, cleanup := startTCPMock(t, func(s net.Conn) {})
	defer cleanup()
	if err := Upgrade(context.Background(), conn, model.ProtocolTLS, ""); err == nil {
		t.Fatalf("expected error for non-STARTTLS protocol")
	}
}

func TestEdgeCasesAndContextCancel(t *testing.T) {
	t.Run("context_canceled_mid_upgrade", func(t *testing.T) {
		hold := make(chan struct{})
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			<-hold
		})
		defer func() {
			close(hold)
			cleanup()
		}()
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()
		err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("smtp_ehlo_421_and_500_and_bad_greeting", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			handler func(net.Conn)
			wantErr error
		}{
			{
				name: "bad_greeting_554",
				handler: func(s net.Conn) {
					fmt.Fprint(s, "554 Rejected\r\n")
				},
			},
			{
				name: "ehlo_421",
				handler: func(s net.Conn) {
					r := bufio.NewReader(s)
					fmt.Fprint(s, "220 mx ready\r\n")
					_, _ = r.ReadString('\n')
					fmt.Fprint(s, "421 Closing\r\n")
				},
				wantErr: ErrTransientThrottle,
			},
			{
				name: "ehlo_500",
				handler: func(s net.Conn) {
					r := bufio.NewReader(s)
					fmt.Fprint(s, "220 mx ready\r\n")
					_, _ = r.ReadString('\n')
					fmt.Fprint(s, "500 Syntax error\r\n")
				},
				wantErr: ErrSTARTTLSUnsupported,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				conn, cleanup := startTCPMock(t, tc.handler)
				defer cleanup()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				err := Upgrade(ctx, conn, model.ProtocolSMTP, "")
				if err == nil {
					t.Fatalf("expected error")
				}
				if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("imap_untagged_bye_and_bad_greeting", func(t *testing.T) {
		conn1, clean1 := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "* OK ready\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "* BYE shutting down\r\n")
		})
		defer clean1()
		if err := Upgrade(context.Background(), conn1, model.ProtocolIMAP, ""); !errors.Is(err, ErrTransientThrottle) {
			t.Fatalf("err = %v, want ErrTransientThrottle", err)
		}

		conn2, clean2 := startTCPMock(t, func(s net.Conn) {
			fmt.Fprint(s, "* BAD unavailable\r\n")
		})
		defer clean2()
		if err := Upgrade(context.Background(), conn2, model.ProtocolIMAP, ""); err == nil {
			t.Fatalf("expected error for * BAD greeting")
		}
	})

	t.Run("pop3_bad_greeting_and_ftp_421_greeting", func(t *testing.T) {
		conn1, clean1 := startTCPMock(t, func(s net.Conn) {
			fmt.Fprint(s, "-ERR busy\r\n")
		})
		defer clean1()
		if err := Upgrade(context.Background(), conn1, model.ProtocolPOP3, ""); err == nil {
			t.Fatalf("expected error for pop3 -ERR greeting")
		}

		conn2, clean2 := startTCPMock(t, func(s net.Conn) {
			fmt.Fprint(s, "421 Too many users\r\n")
		})
		defer clean2()
		if err := Upgrade(context.Background(), conn2, model.ProtocolFTP, ""); !errors.Is(err, ErrTransientThrottle) {
			t.Fatalf("err = %v, want ErrTransientThrottle", err)
		}
	})

	t.Run("ldap_wrong_message_id_and_bad_outer_tag", func(t *testing.T) {
		conn1, clean1 := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, 31)
			_, _ = io.ReadFull(s, buf)
			// messageID = 2 instead of 1
			_, _ = s.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x02, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
		})
		defer clean1()
		if err := Upgrade(context.Background(), conn1, model.ProtocolLDAP, ""); err == nil {
			t.Fatalf("expected error for wrong ldap messageID")
		}

		conn2, clean2 := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, 31)
			_, _ = io.ReadFull(s, buf)
			// Outer tag 0x31 instead of 0x30
			_, _ = s.Write([]byte{0x31, 0x03, 0x02, 0x01, 0x01})
		})
		defer clean2()
		if err := Upgrade(context.Background(), conn2, model.ProtocolLDAP, ""); err == nil {
			t.Fatalf("expected error for wrong ldap outer tag")
		}
	})
}

func TestPostUpgradeNoOverreadAndRemainingEdges(t *testing.T) {
	t.Run("no_overread_after_smtp_upgrade", func(t *testing.T) {
		serverPostUpgrade := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00}
		conn, cleanup := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "220 mx.example.test ESMTP\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "250 STARTTLS\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "220 Ready\r\n")
			_, _ = s.Write(serverPostUpgrade)
		})
		defer cleanup()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := Upgrade(ctx, conn, model.ProtocolSMTP, ""); err != nil {
			t.Fatalf("Upgrade failed: %v", err)
		}
		got := make([]byte, len(serverPostUpgrade))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("ReadFull post-upgrade failed: %v", err)
		}
		if !bytes.Equal(got, serverPostUpgrade) {
			t.Fatalf("post-upgrade bytes = %x, want %x", got, serverPostUpgrade)
		}
	})

	t.Run("malformed_lines_and_ber_edges", func(t *testing.T) {
		// Malformed SMTP status line
		c1, cl1 := startTCPMock(t, func(s net.Conn) { fmt.Fprint(s, "HELLO\r\n") })
		defer cl1()
		if err := Upgrade(context.Background(), c1, model.ProtocolSMTP, ""); err == nil {
			t.Fatal("expected error for malformed SMTP greeting")
		}

		// Malformed SMTP separator
		c2, cl2 := startTCPMock(t, func(s net.Conn) { fmt.Fprint(s, "220*bad\r\n") })
		defer cl2()
		if err := Upgrade(context.Background(), c2, model.ProtocolSMTP, ""); err == nil {
			t.Fatal("expected error for malformed SMTP separator")
		}

		// POP3 malformed response to STLS
		c3, cl3 := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "+OK ready\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "GARBAGE\r\n")
		})
		defer cl3()
		if err := Upgrade(context.Background(), c3, model.ProtocolPOP3, ""); err == nil {
			t.Fatal("expected error for malformed POP3 response")
		}

		// IMAP malformed tagged response
		c4, cl4 := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "* OK ready\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "a001 WAT\r\n")
		})
		defer cl4()
		if err := Upgrade(context.Background(), c4, model.ProtocolIMAP, ""); err == nil {
			t.Fatal("expected error for malformed IMAP response")
		}

		// FTP unexpected non-5xx response to AUTH TLS
		c5, cl5 := startTCPMock(t, func(s net.Conn) {
			r := bufio.NewReader(s)
			fmt.Fprint(s, "220 ready\r\n")
			_, _ = r.ReadString('\n')
			fmt.Fprint(s, "331 Need password\r\n")
		})
		defer cl5()
		if err := Upgrade(context.Background(), c5, model.ProtocolFTP, ""); err == nil {
			t.Fatal("expected error for unexpected FTP 331")
		}

		// LDAP inner BER negative integer & truncated diagnosticMessage
		c6, cl6 := startTCPMock(t, func(s net.Conn) {
			buf := make([]byte, 31)
			_, _ = io.ReadFull(s, buf)
			_, _ = s.Write([]byte{0x30, 0x0a, 0x02, 0x01, 0x01, 0x78, 0x05, 0x0a, 0x01, 0x01, 0x04, 0x00})
		})
		defer cl6()
		if err := Upgrade(context.Background(), c6, model.ProtocolLDAP, ""); err == nil {
			t.Fatal("expected error for missing diagnosticMessage")
		}
	})
}
