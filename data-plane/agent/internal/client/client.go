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
	"time"
)

// ErrUnauthorized is a 401 answer: the enrollment token was refused, or the device token was
// not accepted (revoked device, unknown key, or a clock far off).
var ErrUnauthorized = errors.New("the server did not accept this device's credentials")

// ErrRateLimited is a 429 answer.
var ErrRateLimited = errors.New("too many requests; try again in a minute")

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

func (c *Client) post(ctx context.Context, path, bearer string, body any, want int, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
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
	default:
		return &StatusError{Code: resp.StatusCode}
	}
}

// StatusError is any other unexpected HTTP status.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("server answered HTTP %d", e.Code) }
