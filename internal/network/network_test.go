package network

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
	"minerguard/internal/types"
)

type mockSocketProvider struct {
	conns []gnet.ConnectionStat
	err   error
}

func (m mockSocketProvider) Connections(_ context.Context) ([]gnet.ConnectionStat, error) {
	return m.conns, m.err
}

// NET-01 & NET-02: Socket state filtering and pool port flagging.
func TestNET01_NET02_SocketStateAndPoolPortFiltering(t *testing.T) {
	det, err := NewDetector(DefaultBlocklist(), true, false)
	if err != nil {
		t.Fatal(err)
	}

	det.socketProvider = mockSocketProvider{
		conns: []gnet.ConnectionStat{
			{Pid: 101, Type: syscall.SOCK_STREAM, Status: "ESTABLISHED", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 3333}},
			{Pid: 102, Type: syscall.SOCK_STREAM, Status: "SYN_SENT", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 14444}},
			{Pid: 103, Type: syscall.SOCK_STREAM, Status: "LISTEN", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 4444}},
			{Pid: 104, Type: syscall.SOCK_STREAM, Status: "TIME_WAIT", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 8888}},
			{Pid: 105, Type: syscall.SOCK_STREAM, Status: "ESTABLISHED", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 443}},
			{Pid: 106, Type: syscall.SOCK_STREAM, Status: "ESTABLISHED", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 22}},
			{Pid: 107, Type: syscall.SOCK_STREAM, Status: "ESTABLISHED", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 45700}},
		},
	}

	res, err := det.ScanSockets(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// NET-01: Only ESTABLISHED & SYN_SENT evaluated; LISTEN (103) and TIME_WAIT (104) ignored.
	if res.ActiveNetPIDs[103] || res.ActiveNetPIDs[104] {
		t.Fatalf("NET-01 failed: LISTEN/TIME_WAIT sockets should not be marked active outbound")
	}
	if !res.ActiveNetPIDs[101] || !res.ActiveNetPIDs[102] {
		t.Fatalf("NET-01 failed: ESTABLISHED and SYN_SENT PIDs must be recorded")
	}

	// NET-02: Pool ports 3333, 14444, 45700 flagged; 443 and 22 ignored when IP is non-blocklisted.
	if len(res.FindingsByPID[101]) != 1 || len(res.FindingsByPID[102]) != 1 || len(res.FindingsByPID[107]) != 1 {
		t.Fatalf("NET-02 failed: expected pool port findings on PIDs 101, 102, 107, got %+v", res.FindingsByPID)
	}
	if len(res.FindingsByPID[105]) != 0 || len(res.FindingsByPID[106]) != 0 {
		t.Fatalf("NET-02 failed: standard ports 443/22 should not be flagged on non-blocklisted IP")
	}
}

// NET-03: Bounded forward DNS resolver cache (<= 250ms timeout, <= 10 workers).
func TestNET03_ForwardDNSCacheTimeoutAndWorkers(t *testing.T) {
	domains := []string{"supportxmr.com", "slowpool.org"}
	for i := 0; i < 15; i++ {
		domains = append(domains, fmt.Sprintf("pool%d.example.org", i))
	}

	det, err := NewDetector(&types.Blocklist{
		Version: 1,
		Domains: domains,
		Ports:   []uint32{3333},
	}, false, false)
	if err != nil {
		t.Fatal(err)
	}

	var activeWorkers atomic.Int32
	var maxConcurrent atomic.Int32

	det.lookupHost = func(ctx context.Context, host string) ([]string, error) {
		cur := activeWorkers.Add(1)
		defer activeWorkers.Add(-1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}

		if host == "supportxmr.com" {
			time.Sleep(20 * time.Millisecond)
			return []string{"192.0.2.99"}, nil
		}
		if host == "slowpool.org" {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return []string{"192.0.2.200"}, nil
			}
		}
		return nil, errors.New("nxdomain")
	}

	start := time.Now()
	resolved := det.WarmDNSCache(context.Background())
	elapsed := time.Since(start)

	if resolved != 1 {
		t.Fatalf("expected 1 cached IP from supportxmr.com, got %d", resolved)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("expected slowpool.org to abort <=250ms instead of hanging 2s (elapsed=%v)", elapsed)
	}
	if maxConcurrent.Load() > MaxDNSWorkers {
		t.Fatalf("expected <= %d DNS workers, observed %d", MaxDNSWorkers, maxConcurrent.Load())
	}

	c, ok := det.MatchConnection("192.0.2.99", 3333, "tcp")
	if !ok || !c.IsPoolMatch || c.MatchedPool != "supportxmr.com" {
		t.Fatalf("expected cached supportxmr.com mapping, got ok=%v finding=%+v", ok, c)
	}
}

// NET-04 & NET-05: Static IP/CIDR matching and strict --offline mode (AC-04).
func TestNET04_NET05_StaticCIDRAndOfflineSilence(t *testing.T) {
	bl := &types.Blocklist{
		Version: 1,
		Domains: []string{"supportxmr.com", "nanopool.org"},
		IPs:     []string{"198.51.100.42"},
		CIDRs:   []string{"203.0.113.0/24"},
		Ports:   []uint32{3333, 8888, 14433},
	}

	detOffline, err := NewDetector(bl, true, false)
	if err != nil {
		t.Fatal(err)
	}
	dnsCalled := false
	detOffline.lookupHost = func(ctx context.Context, host string) ([]string, error) {
		dnsCalled = true
		return []string{"192.0.2.10"}, nil
	}
	if resolved := detOffline.WarmDNSCache(context.Background()); resolved != 0 || dnsCalled {
		t.Fatalf("NET-05 failed: offline mode performed DNS lookup (resolved=%d, called=%v)", resolved, dnsCalled)
	}

	c1, ok := detOffline.MatchConnection("198.51.100.42", 3333, "tcp")
	if !ok || !c1.IsPoolMatch || c1.MatchedPool != "198.51.100.42" {
		t.Fatalf("NET-04 failed: expected static IP pool match, got ok=%v finding=%+v", ok, c1)
	}
	c2, ok := detOffline.MatchConnection("203.0.113.55", 443, "tcp")
	if !ok || !c2.IsPoolMatch || c2.MatchedPool != "203.0.113.0/24" {
		t.Fatalf("NET-04 failed: expected CIDR pool match, got ok=%v finding=%+v", ok, c2)
	}
	if _, ok := detOffline.MatchConnection("127.0.0.1", 8888, "tcp"); ok {
		t.Fatalf("expected loopback dev port 8888 to be ignored")
	}
}

// NET-06 (default non-dpi build): confirms --dpi degrades cleanly with a warning without crashing.
func TestNET06_DPIGracefulWarning(t *testing.T) {
	det, err := NewDetector(DefaultBlocklist(), true, true)
	if err != nil {
		t.Fatal(err)
	}
	det.socketProvider = mockSocketProvider{
		conns: []gnet.ConnectionStat{
			{Pid: 500, Type: syscall.SOCK_STREAM, Status: "ESTABLISHED", Raddr: gnet.Addr{IP: "93.184.216.34", Port: 3333}},
		},
	}
	res, err := det.ScanSockets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("NET-06 failed: expected warning when --dpi invoked without privilege/dpi build tag")
	}
}

func TestNetwork_HelpersAndLiveScan(t *testing.T) {
	// Default blocklist & invalid CIDR error.
	detDef, err := NewDetector(nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if dom, ok := detDef.MatchDomain("pool.supportxmr.com"); !ok || dom != "supportxmr.com" {
		t.Fatalf("expected subdomain match supportxmr.com, got ok=%v dom=%q", ok, dom)
	}
	if _, ok := detDef.MatchDomain("google.com"); ok {
		t.Fatalf("expected google.com not to match")
	}

	detDef.SeedDNSCache("198.51.100.77", "nanopool.org", 0)
	if f, ok := detDef.MatchConnection("198.51.100.77", 443, "tcp"); !ok || f.MatchedPool != "nanopool.org" {
		t.Fatalf("expected SeedDNSCache match, got ok=%v f=%+v", ok, f)
	}

	if _, err := NewDetector(&types.Blocklist{CIDRs: []string{"invalid-cidr"}}, true, false); err == nil {
		t.Fatalf("expected invalid CIDR error")
	}

	// LoadBlocklist from configs/blocklist.json and missing file error.
	if _, err := LoadBlocklist("nonexistent-blocklist.json"); err == nil {
		t.Fatalf("expected error on missing blocklist file")
	}
	if bl, err := LoadBlocklist("../../configs/blocklist.json"); err != nil || len(bl.Domains) == 0 {
		t.Fatalf("expected configs/blocklist.json to load, err=%v", err)
	}

	// UDP socket & provider error warning.
	detDef.socketProvider = mockSocketProvider{
		conns: []gnet.ConnectionStat{
			{Pid: 801, Type: syscall.SOCK_DGRAM, Status: "", Raddr: gnet.Addr{IP: "198.51.100.42", Port: 3333}},
		},
	}
	udpRes, err := detDef.ScanSockets(context.Background())
	if err != nil || len(udpRes.FindingsByPID[801]) != 1 || udpRes.FindingsByPID[801][0].Protocol != "udp" {
		t.Fatalf("expected UDP pool finding, got err=%v res=%+v", err, udpRes)
	}

	detDef.socketProvider = mockSocketProvider{err: errors.New("permission denied")}
	errRes, err := detDef.ScanSockets(context.Background())
	if err != nil || len(errRes.Warnings) == 0 {
		t.Fatalf("expected graceful socket error warning, got err=%v warns=%v", err, errRes.Warnings)
	}

	// Live gopsutil socket enumeration smoke test.
	liveDet, _ := NewDetector(DefaultBlocklist(), true, false)
	if _, err := liveDet.ScanSockets(context.Background()); err != nil {
		t.Fatalf("live ScanSockets failed: %v", err)
	}
}
