package alerting

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"minerguard/internal/types"
)

// ALT-01: Webhook formatting (Discord/Slack) & retry/backoff (retries 5xx up to 3x, never retries 4xx).
func TestALT01_WebhookFormattingAndRetryPolicy(t *testing.T) {
	// 1. 5xx twice then 200 -> succeeds on 3rd attempt (Discord payload).
	var attempts5xx atomic.Int32
	var discordBody string
	srv5xx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts5xx.Add(1)
		raw, _ := io.ReadAll(r.Body)
		discordBody = string(raw)
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv5xx.Close()

	report := &types.ScanReport{
		SchemaVersion: types.SchemaVersion,
		Host:          types.HostInfo{Hostname: "test-host"},
		Summary:       types.ScanSummary{High: 1},
		ProcessFindings: []types.ProcessFinding{
			{PID: 4242, Name: "xmrig", RiskScore: 95, Severity: types.SeverityHigh},
		},
	}

	dDiscord := NewDispatcher(srv5xx.URL, FormatDiscord, false)
	dDiscord.BackoffBase = 5 * time.Millisecond
	if err := dDiscord.NotifyHighFindings(context.Background(), report); err != nil {
		t.Fatalf("ALT-01 failed: expected retry on 5xx to succeed on 3rd attempt, got %v", err)
	}
	if attempts5xx.Load() != 3 {
		t.Fatalf("ALT-01 failed: expected 3 attempts on 5xx, got %d", attempts5xx.Load())
	}
	var discordMap map[string]any
	if err := json.Unmarshal([]byte(discordBody), &discordMap); err != nil || discordMap["content"] == "" {
		t.Fatalf("ALT-01 failed: invalid Discord payload %q", discordBody)
	}

	// 2. 4xx -> MUST NOT retry (attempts == 1) and Slack payload validates.
	var attempts4xx atomic.Int32
	var slackBody string
	srv4xx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts4xx.Add(1)
		raw, _ := io.ReadAll(r.Body)
		slackBody = string(raw)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv4xx.Close()

	dSlack := NewDispatcher(srv4xx.URL, FormatSlack, false)
	dSlack.BackoffBase = 5 * time.Millisecond
	if err := dSlack.NotifyHighFindings(context.Background(), report); err == nil {
		t.Fatalf("ALT-01 failed: expected error on HTTP 400")
	}
	if attempts4xx.Load() != 1 {
		t.Fatalf("ALT-01 failed: 4xx must not retry, expected 1 attempt, got %d", attempts4xx.Load())
	}
	var slackMap map[string]any
	if err := json.Unmarshal([]byte(slackBody), &slackMap); err != nil || slackMap["text"] == "" {
		t.Fatalf("ALT-01 failed: invalid Slack payload %q", slackBody)
	}

	// 3. Custom payload format, nil/zero-HIGH no-op, and default constructor coverage.
	dCustom := NewDispatcher(srv5xx.URL, "", false)
	if err := dCustom.NotifyHighFindings(context.Background(), nil); err != nil {
		t.Fatalf("expected nil report no-op, got %v", err)
	}
	if err := dCustom.NotifyHighFindings(context.Background(), &types.ScanReport{}); err != nil {
		t.Fatalf("expected zero-HIGH report no-op, got %v", err)
	}
	attempts5xx.Store(2) // succeed immediately on next request
	if err := dCustom.NotifyHighFindings(context.Background(), report); err != nil {
		t.Fatalf("expected custom payload success, got %v", err)
	}
	var customMap map[string]any
	if err := json.Unmarshal([]byte(discordBody), &customMap); err != nil || customMap["schema_version"] != "1.1" {
		t.Fatalf("expected custom ScanReport JSON payload, got %q", discordBody)
	}

	// 4. Retry exhaustion on persistent 5xx and context cancellation.
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvFail.Close()
	dExhaust := NewDispatcher(srvFail.URL, FormatCustom, false)
	dExhaust.BackoffBase = 2 * time.Millisecond
	if err := dExhaust.NotifyHighFindings(context.Background(), report); err == nil {
		t.Fatalf("expected error after 3 failed 5xx attempts")
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := dExhaust.NotifyHighFindings(cancelCtx, report); err == nil {
		t.Fatalf("expected error on canceled context")
	}

	// 5. Exercise native desktop notification code path safely.
	dDesktop := NewDispatcher("", FormatCustom, true)
	if err := dDesktop.NotifyHighFindings(context.Background(), report); err != nil {
		t.Logf("native notification non-fatal error in CI/headless session: %v", err)
	}
}
