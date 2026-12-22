package alerting

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"minerguard/internal/types"
)

const (
	MaxWebhookRetries = 3
	WebhookTimeout    = 5 * time.Second
)

// WebhookFormat identifies supported webhook payload formats (FR-07.3).
type WebhookFormat string

const (
	FormatCustom  WebhookFormat = "custom"
	FormatDiscord WebhookFormat = "discord"
	FormatSlack   WebhookFormat = "slack"
)

// Dispatcher sends native OS notifications and retryable HTTP POST webhooks on HIGH findings.
type Dispatcher struct {
	WebhookURL    string
	WebhookFormat WebhookFormat
	DesktopNotify bool
	HTTPClient    *http.Client
	BackoffBase   time.Duration
}

// NewDispatcher constructs an alerting Dispatcher.
func NewDispatcher(webhookURL string, format WebhookFormat, desktopNotify bool) *Dispatcher {
	if format == "" {
		format = FormatCustom
	}
	return &Dispatcher{
		WebhookURL:    strings.TrimSpace(webhookURL),
		WebhookFormat: format,
		DesktopNotify: desktopNotify,
		HTTPClient:    &http.Client{Timeout: WebhookTimeout},
		BackoffBase:   500 * time.Millisecond,
	}
}

// NotifyHighFindings emits native OS toast/banner and webhook alerts if any HIGH severity finding is present.
func (d *Dispatcher) NotifyHighFindings(ctx context.Context, report *types.ScanReport) error {
	if report == nil || report.Summary.High == 0 {
		return nil
	}

	var highNames []string
	for _, pf := range report.ProcessFindings {
		if pf.Severity == types.SeverityHigh {
			highNames = append(highNames, fmt.Sprintf("%s (PID %d, score %d)", pf.Name, pf.PID, pf.RiskScore))
		}
	}

	title := "MinerGuard Alert: Cryptojacker Detected"
	summary := fmt.Sprintf("Host %s detected %d HIGH-risk process(es): %s",
		report.Host.Hostname, report.Summary.High, strings.Join(highNames, ", "))

	if d.DesktopNotify {
		_ = sendNativeNotification(title, summary)
	}

	if d.WebhookURL != "" {
		return d.sendWebhookWithRetry(ctx, title, summary, report)
	}
	return nil
}

func (d *Dispatcher) sendWebhookWithRetry(ctx context.Context, title, summary string, report *types.ScanReport) error {
	payload, err := d.buildPayload(title, summary, report)
	if err != nil {
		return err
	}

	client := d.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: WebhookTimeout}
	}
	backoff := d.BackoffBase
	if backoff <= 0 {
		backoff = 500 * time.Millisecond
	}

	var lastErr error
	for attempt := 1; attempt <= MaxWebhookRetries; attempt++ {
		reqCtx, cancel := context.WithTimeout(ctx, WebhookTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, d.WebhookURL, bytes.NewReader(payload))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		cancel()
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
			// Do not retry client 4xx errors (ALT-01).
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				return fmt.Errorf("webhook client error HTTP %d (not retrying)", resp.StatusCode)
			}
			lastErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		} else {
			lastErr = err
		}

		if attempt < MaxWebhookRetries {
			wait := backoff * (1 << (attempt - 1))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return fmt.Errorf("webhook failed after %d attempts: %w", MaxWebhookRetries, lastErr)
}

func (d *Dispatcher) buildPayload(title, summary string, report *types.ScanReport) ([]byte, error) {
	switch d.WebhookFormat {
	case FormatDiscord:
		return json.Marshal(map[string]any{
			"content": fmt.Sprintf("**%s**\n%s", title, summary),
		})
	case FormatSlack:
		return json.Marshal(map[string]any{
			"text": fmt.Sprintf("*%s*\n%s", title, summary),
		})
	default:
		return json.Marshal(report)
	}
}
