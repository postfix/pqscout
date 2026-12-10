package scanner

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

const (
	defaultConcurrency      = 16
	defaultProbeTimeout     = 5 * time.Second
	defaultTargetTimeout    = 60 * time.Second
	defaultMaxProbesPerHost = 120
	circuitBreakerThreshold = 3
)

type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type LookupIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

type Config struct {
	Concurrency      int
	PerHostDelay     time.Duration
	ProbeTimeout     time.Duration
	TargetTimeout    time.Duration
	MaxProbesPerHost int
	Dialer           DialContextFunc
	Resolver         LookupIPFunc
}

type Runner struct {
	cfg     Config
	probers map[model.Protocol]model.Prober
}

func NewRunner(cfg Config, probers map[model.Protocol]model.Prober) *Runner {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = defaultConcurrency
	}
	if cfg.PerHostDelay < 0 {
		cfg.PerHostDelay = 0
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = defaultProbeTimeout
	}
	if cfg.TargetTimeout <= 0 {
		cfg.TargetTimeout = defaultTargetTimeout
	}
	if cfg.MaxProbesPerHost <= 0 {
		cfg.MaxProbesPerHost = defaultMaxProbesPerHost
	}
	if cfg.Dialer == nil {
		cfg.Dialer = (&net.Dialer{}).DialContext
	}
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver.LookupNetIP
	}
	copiedProbers := make(map[model.Protocol]model.Prober, len(probers))
	maps.Copy(copiedProbers, probers)
	return &Runner{
		cfg:     cfg,
		probers: copiedProbers,
	}
}

type resolvedTarget struct {
	index        int
	laneKey      string
	candidateIPs []netip.Addr
}

func (r *Runner) Run(ctx context.Context, targets []model.Target) []model.EndpointResult {
	results := make([]model.EndpointResult, len(targets))
	if len(targets) == 0 {
		return results
	}

	for i, t := range targets {
		results[i].Target = t
		for _, w := range t.InitWarnings {
			results[i].AppendWarning(w)
		}
	}

	// Step 1: Bounded DNS pre-resolution.
	resolved := r.preResolve(ctx, targets, results)
	if len(resolved) == 0 {
		return results
	}

	// Step 2: IP-lane grouping & round-robin fair scheduling.
	r.scheduleAndRun(ctx, targets, resolved, results)

	return results
}

type ipLane struct {
	key    string
	queue  []resolvedTarget
	active bool
}

type laneScheduler struct {
	mu        sync.Mutex
	cond      *sync.Cond
	lanes     []*ipLane
	cursor    int
	remaining int
}

func newLaneScheduler(resolved []resolvedTarget) *laneScheduler {
	byKey := make(map[string]*ipLane)
	lanes := make([]*ipLane, 0)
	for _, rt := range resolved {
		l, ok := byKey[rt.laneKey]
		if !ok {
			l = &ipLane{key: rt.laneKey}
			byKey[rt.laneKey] = l
			lanes = append(lanes, l)
		}
		l.queue = append(l.queue, rt)
	}
	s := &laneScheduler{
		lanes:     lanes,
		remaining: len(resolved),
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

func (s *laneScheduler) acquire(ctx context.Context) (resolvedTarget, *ipLane, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for {
		if ctx.Err() != nil || s.remaining == 0 {
			return resolvedTarget{}, nil, false
		}
		n := len(s.lanes)
		for k := range n {
			idx := (s.cursor + k) % n
			l := s.lanes[idx]
			if !l.active && len(l.queue) > 0 {
				rt := l.queue[0]
				l.queue = l.queue[1:]
				l.active = true
				s.cursor = (idx + 1) % n
				return rt, l, true
			}
		}
		s.cond.Wait()
	}
}

func (s *laneScheduler) release(l *ipLane) {
	s.mu.Lock()
	l.active = false
	s.remaining--
	s.cond.Broadcast()
	s.mu.Unlock()
}

func (s *laneScheduler) drainUnstarted() []resolvedTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	var unstarted []resolvedTarget
	for _, l := range s.lanes {
		if len(l.queue) > 0 {
			unstarted = append(unstarted, l.queue...)
			l.queue = nil
		}
	}
	return unstarted
}

func (r *Runner) scheduleAndRun(ctx context.Context, targets []model.Target, resolved []resolvedTarget, results []model.EndpointResult) {
	sched := newLaneScheduler(resolved)
	dialer := newPacedDialer(r.cfg)

	stopWatch := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-ctx.Done():
			sched.mu.Lock()
			sched.cond.Broadcast()
			sched.mu.Unlock()
		case <-stopWatch:
		}
	}()

	workers := min(r.cfg.Concurrency, len(sched.lanes))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				rt, lane, ok := sched.acquire(ctx)
				if !ok {
					return
				}
				r.runTarget(ctx, dialer, targets[rt.index], rt, &results[rt.index])
				sched.release(lane)
			}
		}()
	}

	wg.Wait()
	close(stopWatch)
	watchWG.Wait()

	// If context was cancelled before some queued targets acquired a lane, record structured error.
	if ctx.Err() != nil {
		now := time.Now().UTC()
		code := "dial_error"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			code = "timeout"
		}
		for _, rt := range sched.drainUnstarted() {
			results[rt.index].ScannedAt = now
			results[rt.index].Error = &model.EndpointError{
				Code:    code,
				Stage:   "resolve",
				Message: ctx.Err().Error(),
			}
		}
	}
}

func (r *Runner) runTarget(ctx context.Context, pd *pacedDialer, target model.Target, rt resolvedTarget, out *model.EndpointResult) {
	prober, ok := r.probers[target.Protocol]
	if !ok || prober == nil {
		out.ScannedAt = time.Now().UTC()
		out.Error = &model.EndpointError{
			Code:    "protocol_error",
			Stage:   "resolve",
			Message: fmt.Sprintf("no prober registered for protocol %q", target.Protocol),
		}
		return
	}

	// Start TargetTimeout ONLY after acquiring the IP lane.
	start := time.Now()
	out.ScannedAt = start.UTC()
	targetCtx, cancel := context.WithTimeout(ctx, r.cfg.TargetTimeout)
	defer cancel()

	dialFn := pd.forTarget(target, rt.candidateIPs, out)
	prober.Probe(targetCtx, dialFn, target, out)
	out.DurationMS = time.Since(start).Milliseconds()
}

type breakerKey struct {
	network string
	ip      string
	port    int
}

type pacedDialer struct {
	cfg         Config
	mu          sync.Mutex
	nextAllowed map[string]time.Time
	strikes     map[breakerKey]int
}

func newPacedDialer(cfg Config) *pacedDialer {
	return &pacedDialer{
		cfg:         cfg,
		nextAllowed: make(map[string]time.Time),
		strikes:     make(map[breakerKey]int),
	}
}

func (pd *pacedDialer) isCircuitOpen(network string, ips []string, port int) bool {
	if len(ips) == 0 {
		return false
	}
	pd.mu.Lock()
	defer pd.mu.Unlock()
	for _, ip := range ips {
		if pd.strikes[breakerKey{network: network, ip: ip, port: port}] < circuitBreakerThreshold {
			return false
		}
	}
	return true
}

func (pd *pacedDialer) recordDialFailure(network string, ips []string, port int) {
	pd.mu.Lock()
	for _, ip := range ips {
		pd.strikes[breakerKey{network: network, ip: ip, port: port}]++
	}
	pd.mu.Unlock()
}

func (pd *pacedDialer) resetCircuit(network string, ip string, port int) {
	if ip == "" {
		return
	}
	pd.mu.Lock()
	pd.strikes[breakerKey{network: network, ip: ip, port: port}] = 0
	pd.mu.Unlock()
}

func (pd *pacedDialer) waitTurn(ctx context.Context, ipKeys []string) error {
	if pd.cfg.PerHostDelay <= 0 || len(ipKeys) == 0 {
		return ctx.Err()
	}
	pd.mu.Lock()
	now := time.Now()
	allowedAt := now
	for _, k := range ipKeys {
		if t, ok := pd.nextAllowed[k]; ok && t.After(allowedAt) {
			allowedAt = t
		}
	}
	next := allowedAt.Add(pd.cfg.PerHostDelay)
	for _, k := range ipKeys {
		pd.nextAllowed[k] = next
	}
	pd.mu.Unlock()

	wait := time.Until(allowedAt)
	if wait <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (pd *pacedDialer) recordPinnedPace(ip string) {
	if pd.cfg.PerHostDelay <= 0 || ip == "" {
		return
	}
	pd.mu.Lock()
	next := time.Now().Add(pd.cfg.PerHostDelay)
	if cur, ok := pd.nextAllowed[ip]; !ok || next.After(cur) {
		pd.nextAllowed[ip] = next
	}
	pd.mu.Unlock()
}

func (pd *pacedDialer) forTarget(target model.Target, candidateIPs []netip.Addr, out *model.EndpointResult) model.DialFunc {
	var targetMu sync.Mutex
	portStr := strconv.Itoa(target.Port)
	hostNoBrackets := strings.Trim(target.Host, "[]")
	candidateStrs := make([]string, len(candidateIPs))
	for i, a := range candidateIPs {
		candidateStrs[i] = a.String()
	}

	network := target.Protocol.TransportNetwork()

	return func(ctx context.Context) (net.Conn, error) {
		targetMu.Lock()
		defer targetMu.Unlock()

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if out.ProbesSent >= pd.cfg.MaxProbesPerHost {
			return nil, model.ErrProbeBudgetExceeded
		}

		pinned := out.ResolvedIP
		var paceKeys []string
		var breakerIPs []string
		var dialHost string
		if pinned == "" {
			dialHost = hostNoBrackets
			paceKeys = candidateStrs
			breakerIPs = candidateStrs
		} else {
			dialHost = pinned
			paceKeys = []string{pinned}
			breakerIPs = []string{pinned}
		}

		if pd.isCircuitOpen(network, breakerIPs, target.Port) {
			return nil, model.ErrCircuitOpen
		}

		if err := pd.waitTurn(ctx, paceKeys); err != nil {
			return nil, err
		}

		out.ProbesSent++

		dialCtx, cancel := context.WithTimeout(ctx, pd.cfg.ProbeTimeout)
		defer cancel()

		addr := net.JoinHostPort(dialHost, portStr)
		conn, err := pd.cfg.Dialer(dialCtx, network, addr)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				pd.recordDialFailure(network, breakerIPs, target.Port)
			}
			return nil, err
		}

		resolvedIP := pinned
		if pinned == "" {
			if extracted := extractRemoteIP(conn.RemoteAddr()); extracted != "" {
				resolvedIP = extracted
				out.ResolvedIP = extracted
				if len(candidateStrs) != 1 || candidateStrs[0] != extracted {
					pd.recordPinnedPace(extracted)
				}
			} else if len(candidateStrs) == 1 {
				resolvedIP = candidateStrs[0]
			}
		}
		pd.resetCircuit(network, resolvedIP, target.Port)

		deadline := time.Now().Add(pd.cfg.ProbeTimeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = conn.SetDeadline(deadline)

		return conn, nil
	}
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok && tcpAddr.IP != nil {
		if nip, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
			return nip.Unmap().String()
		}
		return tcpAddr.IP.String()
	}
	if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr.IP != nil {
		if nip, ok := netip.AddrFromSlice(udpAddr.IP); ok {
			return nip.Unmap().String()
		}
		return udpAddr.IP.String()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		if nip, err := netip.ParseAddr(host); err == nil {
			return nip.Unmap().String()
		}
		return host
	}
	if nip, err := netip.ParseAddr(addr.String()); err == nil {
		return nip.Unmap().String()
	}
	return ""
}

func (r *Runner) preResolve(ctx context.Context, targets []model.Target, results []model.EndpointResult) []resolvedTarget {
	type resolveOutcome struct {
		ok           bool
		laneKey      string
		candidateIPs []netip.Addr
	}
	outcomes := make([]resolveOutcome, len(targets))

	var wg sync.WaitGroup
	jobs := make(chan int)
	workers := min(r.cfg.Concurrency, len(targets))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				host := strings.Trim(targets[idx].Host, "[]")
				if addr, err := netip.ParseAddr(host); err == nil {
					unmapped := addr.Unmap()
					outcomes[idx] = resolveOutcome{
						ok:           true,
						laneKey:      "ip:" + unmapped.String(),
						candidateIPs: []netip.Addr{unmapped},
					}
					continue
				}

				start := time.Now()
				lookupCtx, cancel := context.WithTimeout(ctx, r.cfg.ProbeTimeout)
				addrs, err := r.cfg.Resolver(lookupCtx, "ip", host)
				cancel()
				if err != nil || len(addrs) == 0 {
					msg := "no IP addresses returned"
					if err != nil {
						msg = err.Error()
					}
					results[idx].ScannedAt = start.UTC()
					results[idx].DurationMS = time.Since(start).Milliseconds()
					results[idx].Error = &model.EndpointError{
						Code:    "dns_error",
						Stage:   "resolve",
						Message: msg,
					}
					continue
				}

				canon := canonicalIPs(addrs)
				outcomes[idx] = resolveOutcome{
					ok:           true,
					laneKey:      "dns:" + joinIPs(canon),
					candidateIPs: canon,
				}
			}
		}()
	}

	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	resolved := make([]resolvedTarget, 0, len(targets))
	for i, o := range outcomes {
		if o.ok {
			resolved = append(resolved, resolvedTarget{
				index:        i,
				laneKey:      o.laneKey,
				candidateIPs: o.candidateIPs,
			})
		}
	}
	return resolved
}

func canonicalIPs(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		u := a.Unmap()
		if _, exists := seen[u]; !exists {
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
	return out
}

func joinIPs(addrs []netip.Addr) string {
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return strings.Join(parts, ",")
}
