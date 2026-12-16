package tlsprobe

import (
	"bytes"
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/postfix/pqscout/internal/model"
	"github.com/postfix/pqscout/internal/scanner"
)

// fakeClock is a virtual clock: sleeps and simulated I/O advance it, nothing waits.
type fakeClock struct {
	mu     sync.Mutex
	t      time.Time
	start  time.Time
	sleeps []time.Duration
	randV  float64
}

func newFakeClock() *fakeClock {
	now := time.Now()
	return &fakeClock{t: now, start: now}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) elapsed() time.Duration { return c.now().Sub(c.start) }

func (c *fakeClock) waited() time.Duration {
	var sum time.Duration
	for _, d := range c.sleeps {
		sum += d
	}
	return sum
}

func (c *fakeClock) env() env {
	return env{
		now: c.now,
		sleep: func(ctx context.Context, d time.Duration) error {
			c.mu.Lock()
			c.sleeps = append(c.sleeps, d)
			c.mu.Unlock()
			c.advance(d)
			return ctx.Err()
		},
		rand: func() float64 { return c.randV },
	}
}

type actKind int

const (
	actReply actKind = iota
	actReset
	actEOF
	actTimeout
)

// action is how the scripted server answers one ClientHello. delay simulates
// server latency before the answer (virtual time).
type action struct {
	kind  actKind
	data  []byte
	delay time.Duration
}

func reply(data []byte) action { return action{kind: actReply, data: data} }
func resetNow() action         { return action{kind: actReset} }
func eofNow() action           { return action{kind: actEOF} }
func silence() action          { return action{kind: actTimeout} }
func alertRec(d uint8) action  { return reply(buildWireAlert(2, d)) }
func serverHello13(g uint16) []byte {
	return buildWireTLSRecord(tlsRecordHandshake, buildWireServerHelloMsg(VersionTLS13, 0x1301, g, false))
}

// scripted is an in-memory TLS server: it parses each ClientHello and lets the
// handler pick the answer. Deadlines follow the scanner: base timeout, capped by ctx.
type scripted struct {
	clock       *fakeClock
	base        time.Duration
	handler     func(i int, ch parsedWireClientHello) action
	dialErr     func(i int) error // optional: fail the i-th dial (0-based)
	mu          sync.Mutex
	hellos      []parsedWireClientHello
	ioTimeouts  []time.Duration
	retryDials  int
	dials       int
	hardDeadine time.Time
}

func (s *scripted) dial(ctx context.Context) (net.Conn, error) {
	s.mu.Lock()
	i := s.dials
	s.dials++
	if scanner.IsRetry(ctx) {
		s.retryDials++
	}
	s.mu.Unlock()
	if s.dialErr != nil {
		if err := s.dialErr(i); err != nil {
			return nil, err
		}
	}
	base := s.base
	if base == 0 {
		base = 5 * time.Second
	}
	dl := s.clock.now().Add(base)
	if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
		dl = cd
	}
	return &scriptConn{srv: s, deadline: dl}, nil
}

type scriptConn struct {
	net.Conn
	srv      *scripted
	deadline time.Time
	wbuf     bytes.Buffer
	rbuf     *bytes.Reader
	done     bool
}

func (c *scriptConn) Write(p []byte) (int, error)        { return c.wbuf.Write(p) }
func (c *scriptConn) Close() error                       { return nil }
func (c *scriptConn) SetDeadline(t time.Time) error      { c.deadline = t; return nil }
func (c *scriptConn) SetReadDeadline(t time.Time) error  { c.deadline = t; return nil }
func (c *scriptConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *scriptConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *scriptConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }

func (c *scriptConn) Read(p []byte) (int, error) {
	if !c.done {
		c.done = true
		ch, err := readAndParseWireClientHello(bytes.NewReader(c.wbuf.Bytes()))
		if err != nil {
			return 0, err
		}
		c.srv.mu.Lock()
		i := len(c.srv.hellos)
		c.srv.hellos = append(c.srv.hellos, ch)
		c.srv.mu.Unlock()
		act := c.srv.handler(i, ch)
		timeoutLeft := c.deadline.Sub(c.srv.clock.now())
		if act.delay > 0 {
			if act.delay >= timeoutLeft {
				c.srv.clock.advance(timeoutLeft)
				c.srv.recordTimeout(timeoutLeft)
				return 0, &net.OpError{Op: "read", Err: timeoutErr{}}
			}
			c.srv.clock.advance(act.delay)
		}
		switch act.kind {
		case actReset:
			return 0, &net.OpError{Op: "read", Err: syscall.ECONNRESET}
		case actEOF:
			return 0, io.EOF
		case actTimeout:
			if timeoutLeft < 0 {
				timeoutLeft = 0
			}
			c.srv.clock.advance(timeoutLeft)
			c.srv.recordTimeout(timeoutLeft)
			return 0, &net.OpError{Op: "read", Err: timeoutErr{}}
		}
		c.rbuf = bytes.NewReader(act.data)
	}
	return c.rbuf.Read(p)
}

func (s *scripted) recordTimeout(d time.Duration) {
	s.mu.Lock()
	s.ioTimeouts = append(s.ioTimeouts, d)
	s.mu.Unlock()
}

// isControl reports whether ch is the classical control hello of a TLS 1.3 host.
func isControl(ch parsedWireClientHello) bool {
	return len(ch.NamedGroups) == 4 && ch.NamedGroups[0] == 0x11ec && ch.NamedGroups[1] == 0x001d
}

func isPQOffer(ch parsedWireClientHello) bool {
	return !isControl(ch) && len(ch.NamedGroups) > 0 && slices.Contains(pqcGroupBatchIDs, ch.NamedGroups[0])
}

// testScan builds a scan over the scripted server with the fake clock and a
// target timeout of hard (virtual) seconds.
func testScan(t *testing.T, srv *scripted, hard time.Duration) (*scan, context.Context, *model.EndpointResult) {
	t.Helper()
	ctx, cancel := context.WithDeadline(context.Background(), srv.clock.now().Add(hard))
	t.Cleanup(cancel)
	p := NewProber(nil, "")
	p.env = srv.clock.env()
	out := &model.EndpointResult{TLS: &model.TLSResult{NegotiatedVersion: "TLS 1.3"}}
	tgt := model.Target{Host: "127.0.0.1", Port: 443, Protocol: model.ProtocolTLS, SNI: "x.example.test"}
	return p.newScan(ctx, srv.dial, tgt, out), ctx, out
}

func classicalRequest() request {
	return request{
		stage:  "tls_groups",
		groups: []uint16{0x001d},
		opts: HelloOptions{
			Version: VersionTLS13, SNI: "x.example.test", CipherSuites: tls13SuiteIDs,
			NamedGroups: []uint16{0x001d}, KeyShareGroup: 0x001d, IncludePQCSigAlgs: true,
		},
	}
}

func pqRequest(groups ...uint16) request {
	return request{
		stage:  "tls_groups",
		groups: groups,
		pq:     true,
		opts: HelloOptions{
			Version: VersionTLS13, SNI: "x.example.test", CipherSuites: tls13SuiteIDs,
			NamedGroups: groups, EmptyKeyShare: true, IncludePQCSigAlgs: true,
		},
	}
}

func recordsWhere(out *model.EndpointResult, pred func(model.ProbeRecord) bool) []model.ProbeRecord {
	var r []model.ProbeRecord
	for _, p := range out.Probes {
		if pred(p) {
			r = append(r, p)
		}
	}
	return r
}

func durations(ds ...int) []time.Duration {
	out := make([]time.Duration, len(ds))
	for i, d := range ds {
		out[i] = time.Duration(d) * time.Second
	}
	return out
}
