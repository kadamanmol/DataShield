// Package devicetoken signs the short-lived EdDSA tokens a device sends to the control plane.
//
// The format is a compact JWS (JWT) built from the standard library only, so the agent has no
// third-party dependencies. JSON is written with sorted keys and no spaces, which makes tokens
// byte-for-byte reproducible and lets Go and Python share one test vector.
package devicetoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Audience must match the backend's device_token_audience.
const Audience = "datashield-device-api"

// Lifetime is how long a token is valid. The backend accepts at most 300 seconds.
const Lifetime = 120 * time.Second

// Fields are declared in alphabetical order: encoding/json keeps declaration order.
type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type claims struct {
	Aud string `json:"aud"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
	Jti string `json:"jti"`
	Sub string `json:"sub"`
}

// Params are the inputs to a token. Now and Jti are explicit so tests can be deterministic.
type Params struct {
	CredentialID string
	DeviceID     string
	Now          time.Time
	Jti          string
}

var b64 = base64.RawURLEncoding

// Sign builds and signs a token.
func Sign(key ed25519.PrivateKey, p Params) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("devicetoken: invalid private key")
	}
	if p.CredentialID == "" || p.DeviceID == "" || p.Jti == "" {
		return "", errors.New("devicetoken: credential id, device id and jti are required")
	}
	h, err := json.Marshal(header{Alg: "EdDSA", Kid: p.CredentialID, Typ: "JWT"})
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims{
		Aud: Audience,
		Exp: p.Now.Add(Lifetime).Unix(),
		Iat: p.Now.Unix(),
		Jti: p.Jti,
		Sub: p.DeviceID,
	})
	if err != nil {
		return "", err
	}
	signingInput := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig := ed25519.Sign(key, []byte(signingInput))
	return signingInput + "." + b64.EncodeToString(sig), nil
}

// New signs a token for now with a random token id.
func New(key ed25519.PrivateKey, credentialID, deviceID string) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	return Sign(key, Params{
		CredentialID: credentialID,
		DeviceID:     deviceID,
		Now:          time.Now(),
		Jti:          hex.EncodeToString(jti),
	})
}
