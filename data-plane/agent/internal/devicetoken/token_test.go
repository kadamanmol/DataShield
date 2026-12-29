package devicetoken

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// vector is shared with the backend test tests/test_device_token_contract.py.
type vector struct {
	SeedHex      string `json:"seed_hex"`
	PublicKeyB64 string `json:"public_key_b64"`
	CredentialID string `json:"credential_id"`
	DeviceID     string `json:"device_id"`
	Iat          int64  `json:"iat"`
	Jti          string `json:"jti"`
	Token        string `json:"token"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/device_token_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func keyFromSeedHex(t *testing.T, s string) ed25519.PrivateKey {
	t.Helper()
	seed := make([]byte, 32)
	for i := 0; i < 32; i++ {
		var b byte
		for _, c := range s[2*i : 2*i+2] {
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				b |= byte(c-'a') + 10
			default:
				t.Fatalf("bad seed hex")
			}
		}
		seed[i] = b
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestSharedVectorMatchesBackend(t *testing.T) {
	v := loadVector(t)
	key := keyFromSeedHex(t, v.SeedHex)
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if pub != v.PublicKeyB64 {
		t.Fatalf("public key mismatch: %s", pub)
	}
	got, err := Sign(key, Params{
		CredentialID: v.CredentialID,
		DeviceID:     v.DeviceID,
		Now:          time.Unix(v.Iat, 0),
		Jti:          v.Jti,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != v.Token {
		t.Fatalf("token differs from shared vector\n got: %s\nwant: %s", got, v.Token)
	}
}

func TestTokenShapeAndLifetime(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	tok, err := New(key, "cred-1", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("want 3 parts, got %d", len(parts))
	}
	var h header
	var c claims
	hb, _ := b64.DecodeString(parts[0])
	cb, _ := b64.DecodeString(parts[1])
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		t.Fatal(err)
	}
	if h.Alg != "EdDSA" || h.Kid != "cred-1" {
		t.Fatalf("bad header %+v", h)
	}
	if c.Aud != Audience || c.Sub != "dev-1" || c.Jti == "" {
		t.Fatalf("bad claims %+v", c)
	}
	if life := c.Exp - c.Iat; life <= 0 || life > 120 {
		t.Fatalf("lifetime %d outside (0, 120]", life)
	}
	sig, _ := b64.DecodeString(parts[2])
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("signature does not verify")
	}
}

func TestSignRejectsMissingFields(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	if _, err := Sign(key, Params{DeviceID: "d", Jti: "j", Now: time.Now()}); err == nil {
		t.Fatal("expected error without credential id")
	}
	if _, err := Sign(ed25519.PrivateKey{1, 2}, Params{CredentialID: "c", DeviceID: "d", Jti: "j"}); err == nil {
		t.Fatal("expected error for bad key")
	}
}
