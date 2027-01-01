// Package client talks to the DataShield control plane's device API.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ErrUnauthorized is a 401 answer: the enrollment token was refused, or the device token was
// not accepted (revoked device, unknown key, or a clock far off).
var ErrUnauthorized = errors.New("the server did not accept this device's credentials")

// ErrRateLimited is a 429 answer.
var ErrRateLimited = errors.New("too many requests; try again in a minute")

// ErrTooLarge is a 413 answer: the findings upload is over the server's 2 MiB limit. Resending
// the same body cannot succeed.
var ErrTooLarge = errors.New("the server refused the upload as too large (over 2 MiB)")

// Client calls the device API under BaseURL (for example https://api.example.com).
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// New returns a client with a sane timeout.
func New(baseURL string) *Client {
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// EnrollRequest mirrors the backend's EnrollRequest.
type EnrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	PublicKey       string `json:"public_key"`
	Name            string `json:"name"`
	Platform        string `json:"platform"`
	OSVersion       string `json:"os_version,omitempty"`
	AgentVersion    string `json:"agent_version,omitempty"`
}

// EnrollResponse mirrors the backend's EnrollResponse.
type EnrollResponse struct {
	DeviceID       string `json:"device_id"`
	CredentialID   string `json:"credential_id"`
	OrganizationID string `json:"organization_id"`
}

// HeartbeatRequest mirrors the backend's HeartbeatRequest.
type HeartbeatRequest struct {
	OSVersion    string `json:"os_version,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
}

// HeartbeatResponse mirrors the backend's HeartbeatResponse.
type HeartbeatResponse struct {
	Status     string    `json:"status"`
	ServerTime time.Time `json:"server_time"`
}

// Enroll exchanges a one-time enrollment token and the device's public key for device ids.
func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (EnrollResponse, error) {
	var out EnrollResponse
	err := c.post(ctx, "/v1/devices/enroll", "", req, http.StatusCreated, &out)
	return out, err
}

// Heartbeat reports that the agent is alive. token is a signed device token.
func (c *Client) Heartbeat(ctx context.Context, token string, req HeartbeatRequest) (HeartbeatResponse, error) {
	var out HeartbeatResponse
	err := c.post(ctx, "/v1/devices/heartbeat", token, req, http.StatusOK, &out)
	return out, err
}

// FindingsCounts mirrors the backend's UploadCounts.
type FindingsCounts struct {
	Tools               int `json:"tools"`
	MCPServers          int `json:"mcp_servers"`
	Folders             int `json:"folders"`
	AccessEdges         int `json:"access_edges"`
	Files               int `json:"files"`
	Findings            int `json:"findings"`
	ResolvedFindings    int `json:"resolved_findings"`
	ResolvedAccessEdges int `json:"resolved_access_edges"`
	NotObservedAssets   int `json:"not_observed_assets"`
}

// FindingsResponse mirrors the backend's FindingsUploadResponse.
type FindingsResponse struct {
	BatchID string         `json:"batch_id"`
	Status  string         `json:"status"` // "accepted" or "duplicate"
	Counts  FindingsCounts `json:"counts"`
}

// UploadFindings sends one findings batch (contract device-findings-v1). body is the batch's JSON,
// already encoded, so a retry resends exactly the same bytes. token must be a fresh device token:
// the server accepts each token once.
func (c *Client) UploadFindings(ctx context.Context, token string, body []byte) (FindingsResponse, error) {
	var out FindingsResponse
	err := c.postRaw(ctx, "/v1/devices/findings", token, body, http.StatusOK, &out)
	return out, err
}

// MCPEventsResponse mirrors the backend's McpEventsUploadResponse.
type MCPEventsResponse struct {
	Accepted int `json:"accepted"` // newly stored events; replayed event ids are ignored
}

// UploadMCPEvents sends one batch of MCP proxy events (POST /v1/devices/mcp-events, wave 2
// contract). Same auth as UploadFindings: token must be a fresh device token.
func (c *Client) UploadMCPEvents(ctx context.Context, token string, body []byte) (MCPEventsResponse, error) {
	var out MCPEventsResponse
	err := c.postRaw(ctx, "/v1/devices/mcp-events", token, body, http.StatusOK, &out)
	return out, err
}

func (c *Client) post(ctx context.Context, path, bearer string, body any, want int, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.postRaw(ctx, path, bearer, raw, want, out)
}

func (c *Client) postRaw(ctx context.Context, path, bearer string, raw []byte, want int, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "datashield-agent")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == want:
		return json.Unmarshal(payload, out)
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return ErrRateLimited
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	case resp.StatusCode == http.StatusUnprocessableEntity:
		return &RejectedError{Fields: rejectedFields(payload)}
	default:
		return &StatusError{Code: resp.StatusCode}
	}
}

// StatusError is any other unexpected HTTP status.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("server answered HTTP %d", e.Code) }

// RejectedError is a 422 answer: the server refused the request body. Fields lists the places the
// server named (for example "body.findings.3.fingerprint: String should match pattern"); the
// server never echoes submitted values, so this is safe to log. Resending the same body cannot
// succeed.
type RejectedError struct{ Fields []string }

func (e *RejectedError) Error() string {
	if len(e.Fields) == 0 {
		return "the server rejected the request (HTTP 422)"
	}
	return "the server rejected the request (HTTP 422): " + strings.Join(e.Fields, "; ")
}

// rejectedFields reads up to five field errors from the API's error envelope.
func rejectedFields(payload []byte) []string {
	var env struct {
		Error struct {
			Details []struct {
				Field   string `json:"field"`
				Message string `json:"message"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(payload, &env) != nil {
		return nil
	}
	var out []string
	for i, d := range env.Error.Details {
		if i == 5 {
			out = append(out, fmt.Sprintf("and %d more", len(env.Error.Details)-5))
			break
		}
		out = append(out, truncate(d.Field, 120)+": "+truncate(d.Message, 200))
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
