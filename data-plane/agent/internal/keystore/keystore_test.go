package keystore

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestMemoryStore(t *testing.T) {
	var m Memory
	if _, err := m.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	if err := m.Save(key); err != nil {
		t.Fatal(err)
	}
	got, err := m.Load()
	if err != nil || !got.Equal(key) {
		t.Fatalf("loaded key differs: %v", err)
	}
	_ = m.Delete()
	if _, err := m.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatal("key still present after delete")
	}
}

func TestSeedToKey(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	got, err := seedToKey(key.Seed())
	if err != nil || !got.Equal(key) {
		t.Fatal("seed did not rebuild the same key")
	}
	if _, err := seedToKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for short seed")
	}
}
