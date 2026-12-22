package network

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
	"minerguard/internal/types"
)

const (
	// MaxDNSWorkers bounds concurrent forward DNS resolution per FR-02.3.
	MaxDNSWorkers = 10
	// DNSQueryTimeout caps each forward DNS lookup at <= 250ms per FR-02.3.
	DNSQueryTimeout = 250 * time.Millisecond
	// DefaultDNSCacheTTL sets the expiration window for cached pool IP mappings.
	DefaultDNSCacheTTL = 15 * time.Minute
)

type cidrEntry struct {
	network *net.IPNet
	raw     string
}

type dnsCacheEntry struct {
	domain    string
	expiresAt time.Time
}

// SocketProvider abstracts OS socket enumeration for deterministic testing (NET-01, NET-02).
type SocketProvider interface {
	Connections(ctx context.Context) ([]gnet.ConnectionStat, error)
}

type gopsutilSocketProvider struct{}

func (gopsutilSocketProvider) Connections(ctx context.Context) ([]gnet.ConnectionStat, error) {
	return gnet.ConnectionsWithContext(ctx, "inet")
}

// Detector maps active sockets to PIDs and evaluates connections against pool ports, IPs, CIDRs, and forward-resolved domains.
type Detector struct {
	blocklist      *types.Blocklist
	ports          map[uint32]bool
	staticIPs      map[string]string
	cidrs          []cidrEntry
	mu             sync.RWMutex
	dnsCache       map[string]dnsCacheEntry
	offline        bool
	dpiEnabled     bool
	lookupHost     func(ctx context.Context, host string) ([]string, error)
	socketProvider SocketProvider
	dpiFn          func(ctx context.Context, targets []types.ConnectionFinding) (map[string]bool, string)
}

// NewDetector builds a network Detector from a Blocklist.
func NewDetector(bl *types.Blocklist, offline, dpiEnabled bool) (*Detector, error) {
	if bl == nil {
		bl = DefaultBlocklist()
	}

	d := &Detector{
		blocklist:      bl,
		ports:          make(map[uint32]bool, len(bl.Ports)),
		staticIPs:      make(map[string]string, len(bl.IPs)),
		dnsCache:       make(map[string]dnsCacheEntry),
		offline:        offline,
		dpiEnabled:     dpiEnabled,
		lookupHost:     (&net.Resolver{}).LookupHost,
		socketProvider: gopsutilSocketProvider{},
		dpiFn:          inspectStratumDPI,
	}

	for _, p := range bl.Ports {
		d.ports[p] = true
	}
	for _, rawIP := range bl.IPs {
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if ip != nil {
			d.staticIPs[ip.String()] = rawIP
		}
	}
	for _, rawCIDR := range bl.CIDRs {
		_, ipNet, err := net.ParseCIDR(strings.TrimSpace(rawCIDR))
		if err != nil {
			return nil, fmt.Errorf("invalid blocklist CIDR %q: %w", rawCIDR, err)
		}
		d.cidrs = append(d.cidrs, cidrEntry{network: ipNet, raw: rawCIDR})
	}

	return d, nil
}

// LoadBlocklist reads and parses a blocklist.json file from disk.
func LoadBlocklist(path string) (*types.Blocklist, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bl types.Blocklist
	if err := json.Unmarshal(data, &bl); err != nil {
		return nil, fmt.Errorf("parse blocklist %s: %w", path, err)
	}
	return &bl, nil
}

// DefaultBlocklist returns the embedded baseline blocklist per FR-02.2 and FR-02.3.
func DefaultBlocklist() *types.Blocklist {
	return &types.Blocklist{
		Version:   1,
		UpdatedAt: "2026-12-22T00:00:00Z",
		Domains: []string{
			"nanopool.org",
			"supportxmr.com",
			"minexmr.com",
			"nicehash.com",
			"f2pool.com",
			"2miners.com",
			"herominers.com",
			"unmineable.com",
			"c3pool.com",
			"hashvault.pro",
		},
		Ports: []uint32{3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 45700},
	}
}

// WarmDNSCache performs bounded concurrent forward DNS lookups for blocklisted domains unless offline mode is active (FR-02.3).
func (d *Detector) WarmDNSCache(ctx context.Context) int {
	if d.offline || d.blocklist == nil || len(d.blocklist.Domains) == 0 {
		return 0
	}

	domains := make(chan string, len(d.blocklist.Domains))
	for _, dom := range d.blocklist.Domains {
		dom = strings.TrimSpace(dom)
		if dom != "" {
			domains <- dom
		}
	}
	close(domains)

	workerCount := MaxDNSWorkers
	if len(d.blocklist.Domains) < workerCount {
		workerCount = len(d.blocklist.Domains)
	}
	if workerCount < 1 {
		return 0
	}

	var (
		wg       sync.WaitGroup
		muCount  sync.Mutex
		resolved int
	)

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for dom := range domains {
				qCtx, cancel := context.WithTimeout(ctx, DNSQueryTimeout)
				ips, err := d.lookupHost(qCtx, dom)
				cancel()
				if err != nil || len(ips) == 0 {
					continue
				}
				now := time.Now()
				d.mu.Lock()
				for _, rawIP := range ips {
					if parsed := net.ParseIP(rawIP); parsed != nil {
						d.dnsCache[parsed.String()] = dnsCacheEntry{
							domain:    dom,
							expiresAt: now.Add(DefaultDNSCacheTTL),
						}
						muCount.Lock()
						resolved++
						muCount.Unlock()
					}
				}
				d.mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return resolved
}

// SeedDNSCache inserts a resolved IP-to-domain mapping into the cache (useful for testing and dynamic updates).
func (d *Detector) SeedDNSCache(ipStr, domain string, ttl time.Duration) {
	parsed := net.ParseIP(strings.TrimSpace(ipStr))
	if parsed == nil {
		return
	}
	if ttl <= 0 {
		ttl = DefaultDNSCacheTTL
	}
	d.mu.Lock()
	d.dnsCache[parsed.String()] = dnsCacheEntry{
		domain:    domain,
		expiresAt: time.Now().Add(ttl),
	}
	d.mu.Unlock()
}

// MatchDomain checks if a hostname matches or is a subdomain of any blocklisted pool domain.
func (d *Detector) MatchDomain(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" || d.blocklist == nil {
		return "", false
	}
	for _, dom := range d.blocklist.Domains {
		ld := strings.ToLower(strings.TrimSpace(dom))
		if ld == "" {
			continue
		}
		if h == ld || strings.HasSuffix(h, "."+ld) {
			return ld, true
		}
	}
	return "", false
}

// MatchConnection evaluates a remote endpoint against forward DNS cache, static IPs/CIDRs, and pool ports.
func (d *Detector) MatchConnection(remoteIP string, remotePort uint32, proto string) (types.ConnectionFinding, bool) {
	finding := types.ConnectionFinding{
		RemoteIP:   remoteIP,
		RemotePort: remotePort,
		Protocol:   proto,
	}

	parsed := net.ParseIP(strings.TrimSpace(remoteIP))
	normIP := remoteIP
	if parsed != nil {
		normIP = parsed.String()
		finding.RemoteIP = normIP
	}

	now := time.Now()
	d.mu.RLock()
	if entry, ok := d.dnsCache[normIP]; ok && now.Before(entry.expiresAt) {
		finding.MatchedPool = entry.domain
		finding.IsPoolMatch = true
	}
	d.mu.RUnlock()

	if !finding.IsPoolMatch {
		if label, ok := d.staticIPs[normIP]; ok {
			finding.MatchedPool = label
			finding.IsPoolMatch = true
		}
	}

	if !finding.IsPoolMatch && parsed != nil {
		for _, c := range d.cidrs {
			if c.network.Contains(parsed) {
				finding.MatchedPool = c.raw
				finding.IsPoolMatch = true
				break
			}
		}
	}

	if d.ports[remotePort] {
		finding.IsPoolPort = true
	}

	if parsed != nil && parsed.IsLoopback() && !finding.IsPoolMatch {
		return types.ConnectionFinding{}, false
	}

	if !finding.IsPoolMatch && !finding.IsPoolPort {
		return types.ConnectionFinding{}, false
	}

	return finding, true
}

// SocketScanResult contains per-PID matched connections, all PIDs with outbound connections, and non-fatal warnings.
type SocketScanResult struct {
	FindingsByPID map[int32][]types.ConnectionFinding
	ActiveNetPIDs map[int32]bool
	Warnings      []string
}

// ScanSockets maps ESTABLISHED and SYN_SENT sockets to owning PIDs (FR-02.1).
func (d *Detector) ScanSockets(ctx context.Context) (*SocketScanResult, error) {
	res := &SocketScanResult{
		FindingsByPID: make(map[int32][]types.ConnectionFinding),
		ActiveNetPIDs: make(map[int32]bool),
		Warnings:      []string{},
	}

	if d.socketProvider == nil {
		d.socketProvider = gopsutilSocketProvider{}
	}
	conns, err := d.socketProvider.Connections(ctx)
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("Socket enumeration limited: %v", err))
		return res, nil
	}

	var dpiTargets []types.ConnectionFinding
	for _, c := range conns {
		if c.Pid <= 0 || c.Raddr.IP == "" || c.Raddr.Port == 0 {
			continue
		}
		if !isOutboundState(c.Type, c.Status) {
			continue
		}
		parsed := net.ParseIP(c.Raddr.IP)
		if parsed != nil && parsed.IsUnspecified() {
			continue
		}

		res.ActiveNetPIDs[c.Pid] = true
		proto := protoName(c.Type)
		finding, matched := d.MatchConnection(c.Raddr.IP, c.Raddr.Port, proto)
		if !matched {
			continue
		}
		if d.dpiEnabled && (finding.IsPoolPort || finding.IsPoolMatch) && proto == "tcp" {
			dpiTargets = append(dpiTargets, finding)
		}
		res.FindingsByPID[c.Pid] = append(res.FindingsByPID[c.Pid], finding)
	}

	if d.dpiEnabled {
		dpiHandler := d.dpiFn
		if dpiHandler == nil {
			dpiHandler = inspectStratumDPI
		}
		dpiMatches, dpiWarn := dpiHandler(ctx, dpiTargets)
		if dpiWarn != "" {
			res.Warnings = append(res.Warnings, dpiWarn)
		}
		if len(dpiMatches) > 0 {
			for pid, list := range res.FindingsByPID {
				for i := range list {
					key := fmt.Sprintf("%s:%d", list[i].RemoteIP, list[i].RemotePort)
					if dpiMatches[key] {
						list[i].DPIStratum = true
					}
				}
				res.FindingsByPID[pid] = list
			}
		}
	}

	return res, nil
}

func isOutboundState(sockType uint32, status string) bool {
	if sockType == syscall.SOCK_DGRAM {
		return true
	}
	st := strings.ToUpper(strings.TrimSpace(status))
	return st == "ESTABLISHED" || st == "SYN_SENT"
}

func protoName(sockType uint32) string {
	if sockType == syscall.SOCK_DGRAM {
		return "udp"
	}
	return "tcp"
}
