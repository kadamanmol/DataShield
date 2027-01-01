//go:build windows

package keystore

import (
	"crypto/ed25519"
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

// CredentialManager stores the device key's seed and the fingerprint key as two generic
// credentials in the user's Windows Credential Manager ("<Target>/device-key" and
// "<Target>/fingerprint-key"), through advapi32's CredWriteW, CredReadW and CredDeleteW. Windows
// encrypts them with the user's logon secrets (DPAPI); they are never written to the settings
// file. Like the macOS Keychain items, they protect the keys at rest and from other users, not
// from a program running as the same user.
type CredentialManager struct {
	Target string // name prefix; "" is "DataShield Agent"
}

// Default returns the platform key store.
func Default() Store { return CredentialManager{} }

// DefaultFingerprintKeys returns the platform store for the fingerprint key.
func DefaultFingerprintKeys() FingerprintKeys { return CredentialManager{} }

// DefaultPlace names where Default keeps the keys, for messages.
func DefaultPlace() string { return "Windows Credential Manager" }

func (c CredentialManager) target(acct string) string {
	t := c.Target
	if t == "" {
		t = "DataShield Agent"
	}
	return t + "/" + acct
}

func (c CredentialManager) Save(key ed25519.PrivateKey) error {
	if err := credWrite(c.target(account), key.Seed()); err != nil {
		return errors.New("credential manager: could not save device key: " + err.Error())
	}
	return nil
}

func (c CredentialManager) Load() (ed25519.PrivateKey, error) {
	seed, err := credRead(c.target(account))
	if errors.Is(err, errItemNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, errors.New("credential manager: could not read device key: " + err.Error())
	}
	return seedToKey(seed)
}

func (c CredentialManager) Delete() error {
	if err := credDelete(c.target(account)); err != nil {
		return errors.New("credential manager: could not delete device key: " + err.Error())
	}
	return nil
}

func (c CredentialManager) SaveFingerprintKey(key []byte) error {
	if len(key) != FingerprintKeySize {
		return errBadFingerprintKey
	}
	if err := credWrite(c.target(fingerprintAccount), key); err != nil {
		return errors.New("credential manager: could not save fingerprint key: " + err.Error())
	}
	return nil
}

func (c CredentialManager) LoadFingerprintKey() ([]byte, error) {
	key, err := credRead(c.target(fingerprintAccount))
	if errors.Is(err, errItemNotFound) {
		return nil, ErrNoFingerprintKey
	}
	if err != nil {
		return nil, errors.New("credential manager: could not read fingerprint key: " + err.Error())
	}
	if len(key) != FingerprintKeySize {
		return nil, errBadFingerprintKey
	}
	return key, nil
}

func (c CredentialManager) DeleteFingerprintKey() error {
	if err := credDelete(c.target(fingerprintAccount)); err != nil {
		return errors.New("credential manager: could not delete fingerprint key: " + err.Error())
	}
	return nil
}

// advapi32 is one of the DLLs the standard library itself loads, so it comes from System32 only.
var (
	modadvapi32    = syscall.NewLazyDLL("advapi32.dll")
	procCredWriteW = modadvapi32.NewProc("CredWriteW")
	procCredReadW  = modadvapi32.NewProc("CredReadW")
	procCredDelete = modadvapi32.NewProc("CredDeleteW")
	procCredFree   = modadvapi32.NewProc("CredFree")
)

const (
	credTypeGeneric         = 1       // CRED_TYPE_GENERIC
	credPersistLocalMachine = 2       // CRED_PERSIST_LOCAL_MACHINE: this user, this computer, kept across logons
	errorNotFound           = 1168    // ERROR_NOT_FOUND
	maxCredentialBlob       = 5 * 512 // CRED_MAX_CREDENTIAL_BLOB_SIZE
)

// credential is CREDENTIALW.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func credWrite(target string, blob []byte) error {
	if len(blob) == 0 || len(blob) > maxCredentialBlob {
		return errors.New("bad key length")
	}
	name, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	comment, _ := syscall.UTF16PtrFromString("DataShield device agent key")
	user, _ := syscall.UTF16PtrFromString("datashield-agent")
	c := credential{
		Type:               credTypeGeneric,
		TargetName:         name,
		Comment:            comment,
		CredentialBlobSize: uint32(len(blob)), // #nosec G115 -- checked against maxCredentialBlob above
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	r, _, e := procCredWriteW.Call(uintptr(unsafe.Pointer(&c)), 0)
	runtime.KeepAlive(&c)
	runtime.KeepAlive(blob)
	if r == 0 {
		return e
	}
	return nil
}

func credRead(target string) ([]byte, error) {
	name, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	var c *credential
	r, _, e := procCredReadW.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&c)))
	if r == 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == errorNotFound {
			return nil, errItemNotFound
		}
		return nil, e
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(c))) //nolint:errcheck // CredFree returns nothing
	if c.CredentialBlobSize == 0 || c.CredentialBlob == nil {
		return nil, errors.New("stored item is empty")
	}
	return append([]byte(nil), unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize)...), nil
}

// credDelete removes a credential; a missing one is not an error.
func credDelete(target string) error {
	name, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r, _, e := procCredDelete.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0)
	if r == 0 {
		if errno, ok := e.(syscall.Errno); ok && errno == errorNotFound {
			return nil
		}
		return e
	}
	return nil
}
