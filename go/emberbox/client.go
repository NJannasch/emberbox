// Package emberbox provides a zero-dependency Go client for the Emberbox
// Firecracker microVM browser sandbox control API.
package emberbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to `emberbox serve` over authenticated HTTP/JSON.
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// New constructs a Client with sensible defaults (60s timeout).
func New(baseURL, token string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Token:      strings.TrimSpace(token),
		HTTPClient: &http.Client{Timeout: 60 * time.Second},
	}
}

type Session struct {
	Name       string   `json:"name"`
	Slot       int      `json:"slot"`
	State      string   `json:"state"`
	Running    bool     `json:"running"`
	PID        int      `json:"pid"`
	HostRSSMiB float64  `json:"host_rss_mib"`
	Tap        string   `json:"tap"`
	TapRXBytes uint64   `json:"tap_rx_bytes"`
	TapTXBytes uint64   `json:"tap_tx_bytes"`
	NoVNC      string   `json:"novnc"`
	MCP        string   `json:"mcp"`
	Proxy      string   `json:"proxy"`
	Snapshots  []string `json:"snapshots"`
}

type Template struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	DefaultVCPU   int    `json:"default_vcpu"`
	DefaultMemMiB int    `json:"default_mem_mib"`
	DefaultURL    string `json:"default_url"`
}

type CreateOptions struct {
	Name      string `json:"name"`
	Template  string `json:"template,omitempty"`
	StartURL  string `json:"start_url,omitempty"`
	MemMiB    int    `json:"mem_mib,omitempty"`
	VCPU      int    `json:"vcpu,omitempty"`
	Slot      *int   `json:"slot,omitempty"`
	AutoStart *bool  `json:"auto_start,omitempty"`
	Allowlist string `json:"allowlist,omitempty"`
	AskMode   *bool  `json:"ask_mode,omitempty"`
}

type DomainRequest struct {
	ID          string `json:"id"`
	Session     string `json:"session"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	CreatedUnix int64  `json:"created_unix"`
}

type BlockedDomain struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Count        uint64 `json:"count"`
	LastSeenUnix int64  `json:"last_seen_unix"`
}

type RequestsStatus struct {
	Session       string          `json:"session"`
	AskMode       bool            `json:"ask_mode"`
	Pending       []DomainRequest `json:"pending"`
	RecentBlocked []BlockedDomain `json:"recent_blocked"`
}

type FsEntry struct {
	Path  string `json:"path"`
	Size  uint64 `json:"size"`
	Mtime string `json:"mtime"`
}

type DiffReport struct {
	Session  string    `json:"session"`
	Snapshot string    `json:"snapshot"`
	BasePath string    `json:"base_path"`
	Added    []FsEntry `json:"added"`
	Modified []FsEntry `json:"modified"`
	Removed  []FsEntry `json:"removed"`
}

func (c *Client) do(ctx context.Context, method, path string, reqBody any, out any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("emberbox %s %s (HTTP %d): %s", method, path, resp.StatusCode, errObj.Error)
		}
		return fmt.Errorf("emberbox %s %s (HTTP %d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	return out, c.do(ctx, http.MethodGet, "/health", nil, &out)
}

func (c *Client) ListTemplates(ctx context.Context) ([]Template, error) {
	var resp struct {
		Templates []Template `json:"templates"`
	}
	return resp.Templates, c.do(ctx, http.MethodGet, "/templates", nil, &resp)
}

func (c *Client) ListSessions(ctx context.Context) ([]Session, error) {
	var resp struct {
		Sessions []Session `json:"sessions"`
	}
	return resp.Sessions, c.do(ctx, http.MethodGet, "/sessions", nil, &resp)
}

func (c *Client) Inspect(ctx context.Context, name string) (Session, error) {
	var s Session
	return s, c.do(ctx, http.MethodGet, "/sessions/"+url.PathEscape(name)+"/inspect", nil, &s)
}

func (c *Client) CreateSession(ctx context.Context, opts CreateOptions) (Session, error) {
	var resp struct {
		Session Session `json:"session"`
	}
	return resp.Session, c.do(ctx, http.MethodPost, "/sessions", opts, &resp)
}

func (c *Client) Start(ctx context.Context, name string) (Session, error) {
	var resp struct {
		Session Session `json:"session"`
	}
	return resp.Session, c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(name)+"/start", nil, &resp)
}

func (c *Client) Stop(ctx context.Context, name string) (Session, error) {
	var resp struct {
		Session Session `json:"session"`
	}
	return resp.Session, c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(name)+"/stop", nil, &resp)
}

func (c *Client) Thaw(ctx context.Context, name string) (Session, error) {
	var resp struct {
		Session Session `json:"session"`
	}
	return resp.Session, c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(name)+"/thaw", nil, &resp)
}

func (c *Client) Snapshot(ctx context.Context, name, snap string, stayPaused bool) (Session, error) {
	var resp struct {
		Session Session `json:"session"`
	}
	return resp.Session, c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(name)+"/snapshot", map[string]any{
		"snap":        snap,
		"stay_paused": stayPaused,
	}, &resp)
}

func (c *Client) Restore(ctx context.Context, name, snap string) (Session, error) {
	var resp struct {
		Session Session `json:"session"`
	}
	return resp.Session, c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(name)+"/restore", map[string]any{
		"snap": snap,
	}, &resp)
}

func (c *Client) Diff(ctx context.Context, name, snap, guestPath string) (DiffReport, error) {
	var rep DiffReport
	q := url.Values{"snap": {snap}}
	if guestPath != "" {
		q.Set("path", guestPath)
	}
	return rep, c.do(ctx, http.MethodGet, "/sessions/"+url.PathEscape(name)+"/diff?"+q.Encode(), nil, &rep)
}

func (c *Client) GetVNCPassword(ctx context.Context, name string) (string, error) {
	var resp struct {
		Password string `json:"password"`
	}
	return resp.Password, c.do(ctx, http.MethodGet, "/sessions/"+url.PathEscape(name)+"/vnc-password", nil, &resp)
}

func (c *Client) SetVNCPassword(ctx context.Context, name, password string) error {
	return c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(name)+"/vnc-password", map[string]string{
		"password": password,
	}, nil)
}

func (c *Client) GetAllowlist(ctx context.Context, name string) (string, error) {
	var resp struct {
		Allowlist string `json:"allowlist"`
	}
	return resp.Allowlist, c.do(ctx, http.MethodGet, "/sessions/"+url.PathEscape(name)+"/allowlist", nil, &resp)
}

func (c *Client) SetAllowlist(ctx context.Context, name string, domains []string) error {
	content := strings.Join(domains, "\n") + "\n"
	return c.do(ctx, http.MethodPut, "/sessions/"+url.PathEscape(name)+"/allowlist", map[string]string{
		"allowlist": content,
	}, nil)
}

func (c *Client) SetAskMode(ctx context.Context, name string, enabled bool) error {
	return c.do(ctx, http.MethodPut, "/sessions/"+url.PathEscape(name)+"/ask-mode", map[string]bool{
		"ask_mode": enabled,
	}, nil)
}

func (c *Client) ListRequests(ctx context.Context, name string) (RequestsStatus, error) {
	var st RequestsStatus
	return st, c.do(ctx, http.MethodGet, "/sessions/"+url.PathEscape(name)+"/requests", nil, &st)
}

// ResolveRequest approves or denies a Freeze-on-Ask domain request.
// action: "allow_once" | "allow_always" | "deny".
func (c *Client) ResolveRequest(ctx context.Context, name, reqID, action, rule string) error {
	body := map[string]string{"action": action}
	if rule != "" {
		body["rule"] = rule
	}
	return c.do(ctx, http.MethodPost, "/sessions/"+url.PathEscape(name)+"/requests/"+url.PathEscape(reqID), body, nil)
}

// TriageDecision is returned by a Freeze-on-Ask triage callback.
type TriageDecision struct {
	Action string // "allow_once" | "allow_always" | "deny"
	Rule   string // optional wildcard rule for "allow_always"
}

// RunTriageLoop enables Freeze-on-Ask on `session` and polls pending domain
// requests until ctx is cancelled, passing each to `handler` (human or AI agent).
func (c *Client) RunTriageLoop(ctx context.Context, session string, interval time.Duration, handler func(context.Context, DomainRequest) TriageDecision) error {
	if err := c.SetAskMode(ctx, session, true); err != nil {
		return err
	}
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			st, err := c.ListRequests(ctx, session)
			if err != nil {
				continue
			}
			for _, req := range st.Pending {
				dec := handler(ctx, req)
				if dec.Action != "" {
					_ = c.ResolveRequest(ctx, session, req.ID, dec.Action, dec.Rule)
				}
			}
		}
	}
}
