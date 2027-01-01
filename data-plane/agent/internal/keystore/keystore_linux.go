//go:build linux

package keystore

import "sync"

var linuxStore = sync.OnceValue(NewSecretStore)

// Default returns the platform key store: the Secret Service, or a 0600 file (see SecretStore).
func Default() Store { return linuxStore() }

// DefaultFingerprintKeys returns the platform store for the fingerprint key.
func DefaultFingerprintKeys() FingerprintKeys { return linuxStore() }

// DefaultPlace names where Default keeps the keys, for messages.
func DefaultPlace() string { return linuxStore().Place() }
