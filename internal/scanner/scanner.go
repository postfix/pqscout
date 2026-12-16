package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/postfix/pqscout/internal/model"
)

const (
	defaultConcurrency        = 16
	defaultMaxDNSConcurrency  = 32
	directResolverThreshold   = 8
	directFallbackConcurrency = 4
	defaultProbeTimeout       = 5 * time.Second
	defaultTargetTimeout      = 60 * time.Second
	defaultMaxProbesPerHost   = 120
	defaultProgressInterval   = 2 * time.Second
	circuitBreakerThreshold   = 3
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
	DNSServers       []string
	Progress         io.Writer
	ProgressInterval time.Duration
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
	if cfg.ProgressInterval <= 0 {
		cfg.ProgressInterval = defaultProgressInterval
	}
	if cfg.Dialer == nil {
		cfg.Dialer = (&net.Dialer{}).DialContext
	}
	if len(cfg.DNSServers) > 0 {
		cfg.DNSServers = slices.Clone(cfg.DNSServers)
	}
	copiedProbers := make(map[model.Protocol]model.Prober, len(probers))
	maps.Copy(copiedProbers, probers)
	return &Runner{
		cfg:     cfg,
		probers: copiedProbers,
	}
}

// NewDirectResolver returns a LookupIPFunc using Go's pure-Go DNS resolver
// against servers (defaulting to 1.1.1.1:53 and 8.8.8.8:53), falling back to
// net.DefaultResolver for internal or /etc/hosts names.
func NewDirectResolver(servers []string) LookupIPFunc {
	return newDirectResolverWithFallback(servers, net.DefaultResolver.LookupNetIP)
}

func normalizeDNSServers(servers []string) []string {
	var out []string
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err == nil {
			out = append(out, s)
			continue
		}
		out = append(out, net.JoinHostPort(strings.Trim(s, "[]"), "53"))
	}
	if len(out) == 0 {
		return []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return out
}

func newDirectResolverWithFallback(servers []string, fallback LookupIPFunc) LookupIPFunc {
	normalized := normalizeDNSServers(servers)
	resolvers := make([]*net.Resolver, len(normalized))
	for i, srv := range normalized {
		serverAddr := srv
		resolvers[i] = &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(dialCtx, network, serverAddr)
			},
		}
	}
	// Cap fallback concurrency so systemd-resolved never receives a burst on NXDOMAIN floods.
	fallbackSem := make(chan struct{}, directFallbackConcurrency)

	return func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		var lastErr error
		for _, res := range resolvers {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			perTry := 2 * time.Second
			if dl, ok := ctx.Deadline(); ok {
				rem := time.Until(dl)
				if rem <= 0 {
					return nil, context.DeadlineExceeded
				}
				if len(resolvers) > 1 && rem/2 < perTry {
					perTry = max(rem/2, 200*time.Millisecond)
				} else if rem < perTry {
					perTry = rem
				}
			}
			tryCtx, cancel := context.WithTimeout(ctx, perTry)
			addrs, err := res.LookupNetIP(tryCtx, network, host)
			cancel()
			if err == nil && len(addrs) > 0 {
				return addrs, nil
			}
			if err != nil {
				lastErr = err
				var dnsErr *net.DNSError
				if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
					break
				}
			}
		}

		if fallback != nil && ctx.Err() == nil {
			select {
			case fallbackSem <- struct{}{}:
				defer func() { <-fallbackSem }()
				addrs, err := fallback(ctx, network, host)
				if err == nil && len(addrs) > 0 {
					return addrs, nil
				}
				if err != nil {
					return nil, err
				}
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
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

	var completed atomic.Int64
	if r.cfg.Progress != nil {
		stopProgress := startProgressReporter(r.cfg.Progress, int64(len(targets)), &completed, r.cfg.ProgressInterval)
		defer stopProgress()
	}

	// Step 1: Bounded DNS pre-resolution.
	resolved := r.preResolve(ctx, targets, results, &completed)
	if len(resolved) == 0 {
		return results
	}

	// Step 2: IP-lane grouping & round-robin fair scheduling.
	r.scheduleAndRun(ctx, targets, resolved, results, &completed)

	return results
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

type progressLineWriter struct {
	w   io.Writer
	tty bool
}

func (p progressLineWriter) write(final bool, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if p.tty {
		if final {
			_, _ = fmt.Fprintf(p.w, "\r\033[2K%s\n", msg)
			return
		}
		_, _ = fmt.Fprintf(p.w, "\r\033[2K%s", msg)
		return
	}
	_, _ = fmt.Fprintf(p.w, "%s\n", msg)
}

func startProgressReporter(w io.Writer, total int64, completed *atomic.Int64, interval time.Duration) func() {
	return startProgressReporterWithMode(w, isTerminalWriter(w), total, completed, interval)
}

func startProgressReporterWithMode(w io.Writer, tty bool, total int64, completed *atomic.Int64, interval time.Duration) func() {
	if interval <= 0 {
		interval = defaultProgressInterval
	}
	pw := progressLineWriter{w: w, tty: tty}
	start := time.Now()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				doneCount := completed.Load()
				elapsed := time.Since(start)
				rate := 0.0
				if elapsed > 0 {
					rate = float64(doneCount) / elapsed.Seconds()
				}
				pct := float64(doneCount) * 100 / float64(total)
				etaStr := "--"
				if doneCount >= total {
					etaStr = "0s"
				} else if doneCount > 0 && rate > 0 {
					rem := float64(total - doneCount)
					eta := time.Duration(rem / rate * float64(time.Second))
					etaStr = formatProgressDuration(eta)
				}
				pw.write(false, "[scan] %d/%d (%.1f%%, %.1f/s, ETA %s)", doneCount, total, pct, rate, etaStr)
			case <-done:
				doneCount := completed.Load()
				elapsed := time.Since(start)
				rate := 0.0
				if elapsed > 0 {
					rate = float64(doneCount) / elapsed.Seconds()
				}
				pw.write(true, "[scan] completed %d/%d endpoints in %s (%.1f/s)", doneCount, total, formatProgressDuration(elapsed), rate)
				return
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
	}
}

func formatProgressDuration(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	sec := int64(d.Round(time.Second) / time.Second)
	if sec >= 3600 {
		return fmt.Sprintf("%dh%02dm%02ds", sec/3600, (sec%3600)/60, sec%60)
	}
	if sec >= 60 {
		return fmt.Sprintf("%dm%02ds", sec/60, sec%60)
	}
	return fmt.Sprintf("%ds", sec)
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

func (r *Runner) scheduleAndRun(ctx context.Context, targets []model.Target, resolved []resolvedTarget, results []model.EndpointResult, completed *atomic.Int64) {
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
				if completed != nil {
					completed.Add(1)
				}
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
		unstarted := sched.drainUnstarted()
		for _, rt := range unstarted {
			results[rt.index].ScannedAt = now
			results[rt.index].Error = &model.EndpointError{
				Code:    code,
				Stage:   "resolve",
				Message: ctx.Err().Error(),
			}
			results[rt.index].Probes = append(results[rt.index].Probes, model.ProbeRecord{
				Stage: model.StageResolve, Status: model.StatusTimeout, Reason: model.ReasonTargetTimeout,
				Evidence: ctx.Err().Error(),
			})
		}
		if completed != nil && len(unstarted) > 0 {
			completed.Add(int64(len(unstarted)))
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

		retry := IsRetry(ctx)
		if !retry && out.ProbesSent >= pd.cfg.MaxProbesPerHost {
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

		if !retry {
			out.ProbesSent++
		}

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

func (r *Runner) shouldUseDirectResolver(uniqueHostCount int) bool {
	return len(r.cfg.DNSServers) > 0 || uniqueHostCount > directResolverThreshold
}

func (r *Runner) selectPreResolver(uniqueHostCount int) LookupIPFunc {
	if r.cfg.Resolver != nil {
		return r.cfg.Resolver
	}
	if r.shouldUseDirectResolver(uniqueHostCount) {
		return NewDirectResolver(r.cfg.DNSServers)
	}
	return net.DefaultResolver.LookupNetIP
}

func (r *Runner) preResolve(ctx context.Context, targets []model.Target, results []model.EndpointResult, completed *atomic.Int64) []resolvedTarget {
	type resolveOutcome struct {
		ok           bool
		laneKey      string
		candidateIPs []netip.Addr
	}
	type hostGroup struct {
		host    string
		indices []int
	}

	outcomes := make([]resolveOutcome, len(targets))
	groupIndex := make(map[string]int)
	var groups []hostGroup

	for idx, t := range targets {
		host := strings.Trim(t.Host, "[]")
		if addr, err := netip.ParseAddr(host); err == nil {
			unmapped := addr.Unmap()
			outcomes[idx] = resolveOutcome{
				ok:           true,
				laneKey:      "ip:" + unmapped.String(),
				candidateIPs: []netip.Addr{unmapped},
			}
			continue
		}
		key := strings.ToLower(strings.TrimSpace(host))
		if gIdx, exists := groupIndex[key]; exists {
			groups[gIdx].indices = append(groups[gIdx].indices, idx)
		} else {
			groupIndex[key] = len(groups)
			groups = append(groups, hostGroup{
				host:    host,
				indices: []int{idx},
			})
		}
	}

	if len(groups) > 0 {
		resolver := r.selectPreResolver(len(groups))
		workers := min(r.cfg.Concurrency, min(defaultMaxDNSConcurrency, len(groups)))
		jobs := make(chan hostGroup)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for grp := range jobs {
					start := time.Now()
					lookupCtx, cancel := context.WithTimeout(ctx, r.cfg.ProbeTimeout)
					addrs, err := resolver(lookupCtx, "ip", grp.host)
					cancel()
					if err != nil || len(addrs) == 0 {
						msg := "no IP addresses returned"
						if err != nil {
							msg = err.Error()
						}
						scannedAt := start.UTC()
						durMS := time.Since(start).Milliseconds()
						status, reason := model.StatusRefused, model.ReasonDNSError
						if err != nil {
							// A resolver failure is never an internal error.
							if st, rs := model.ClassifyDialError(err); st != model.StatusError {
								status, reason = st, rs
							}
						}
						for _, idx := range grp.indices {
							results[idx].ScannedAt = scannedAt
							results[idx].DurationMS = durMS
							results[idx].Error = &model.EndpointError{
								Code:    "dns_error",
								Stage:   "resolve",
								Message: msg,
							}
							results[idx].Probes = append(results[idx].Probes, model.ProbeRecord{
								Stage: model.StageResolve, Status: status, Reason: reason, Evidence: msg,
							})
						}
						if completed != nil {
							completed.Add(int64(len(grp.indices)))
						}
						continue
					}

					canon := canonicalIPs(addrs)
					laneKey := "dns:" + joinIPs(canon)
					for _, idx := range grp.indices {
						outcomes[idx] = resolveOutcome{
							ok:           true,
							laneKey:      laneKey,
							candidateIPs: canon,
						}
					}
				}
			}()
		}

		for _, grp := range groups {
			jobs <- grp
		}
		close(jobs)
		wg.Wait()
	}

	resolved := make([]resolvedTarget, 0, len(targets))
	for i, o := range outcomes {
		if o.ok {
			resolved = append(resolved, resolvedTarget{
				index: i,
				// The lane is IP set plus port: a retry backoff holds only its own port.
				laneKey:      o.laneKey + "|" + strconv.Itoa(targets[i].Port),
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

type retryKey struct{}

// WithRetry marks ctx so that dials made with it are retry dials (control probes,
// repeated offers). They are paced like any dial but are not counted in
// ProbesSent and are exempt from MaxProbesPerHost.
func WithRetry(ctx context.Context) context.Context { return context.WithValue(ctx, retryKey{}, true) }

// IsRetry reports whether ctx was marked with WithRetry.
func IsRetry(ctx context.Context) bool {
	v, _ := ctx.Value(retryKey{}).(bool)
	return v
}
