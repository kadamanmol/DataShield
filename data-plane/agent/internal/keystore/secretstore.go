package keystore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SecretStore keeps the keys on Linux: in the Secret Service (GNOME Keyring, KWallet) through the
// `secret-tool` command when it is installed and answers, and otherwise in KeyFile, a JSON file
// readable only by the user (0600, its folder 0700). Creating that file prints a one-time warning,
// because a file protects the keys only by its permissions: anyone who can read the user's files
// (a backup, root, malware running as the user) can read them.
//
// Secret Service items carry the attributes service=dev.datashield.agent and account=device-key
// or fingerprint-key. A key is read from the Secret Service first, then from the file. Saving to
// the Secret Service removes any copy left in the file.
type SecretStore struct {
	SecretTool string    // path of secret-tool; "" uses the file only
	KeyFile    string    // the fallback file
	Warn       io.Writer // where the one-time warning goes; nil is os.Stderr
	Service    string    // the service attribute; "" is dev.datashield.agent (tests change it)

	// run runs secret-tool with stdin and returns stdout and stderr; nil runs it for real.
	run func(ctx context.Context, stdin []byte, args ...string) (stdout, stderr []byte, err error)
	mu  sync.Mutex
}

// secretToolTimeout bounds each secret-tool call: a locked keyring may wait for an unlock prompt
// nobody answers (a background service), and that must never hang the agent.
const secretToolTimeout = 20 * time.Second

// NewSecretStore is the Linux store: secret-tool from PATH when installed, and keys.json in the
// agent's settings folder (~/.config/DataShield).
func NewSecretStore() *SecretStore {
	s := &SecretStore{}
	if p, err := exec.LookPath("secret-tool"); err == nil {
		s.SecretTool = p
	}
	if dir, err := os.UserConfigDir(); err == nil {
		s.KeyFile = filepath.Join(dir, "DataShield", "keys.json")
	}
	return s
}

func (s *SecretStore) Save(key ed25519.PrivateKey) error {
	if err := s.save(account, key.Seed()); err != nil {
		return errors.New("keystore: could not save device key: " + err.Error())
	}
	return nil
}

func (s *SecretStore) Load() (ed25519.PrivateKey, error) {
	seed, err := s.load(account)
	if errors.Is(err, errItemNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, errors.New("keystore: could not read device key: " + err.Error())
	}
	return seedToKey(seed)
}

func (s *SecretStore) Delete() error {
	if err := s.delete(account); err != nil {
		return errors.New("keystore: could not delete device key: " + err.Error())
	}
	return nil
}

func (s *SecretStore) SaveFingerprintKey(key []byte) error {
	if len(key) != FingerprintKeySize {
		return errBadFingerprintKey
	}
	if err := s.save(fingerprintAccount, key); err != nil {
		return errors.New("keystore: could not save fingerprint key: " + err.Error())
	}
	return nil
}

func (s *SecretStore) LoadFingerprintKey() ([]byte, error) {
	key, err := s.load(fingerprintAccount)
	if errors.Is(err, errItemNotFound) {
		return nil, ErrNoFingerprintKey
	}
	if err != nil {
		return nil, errors.New("keystore: could not read fingerprint key: " + err.Error())
	}
	if len(key) != FingerprintKeySize {
		return nil, errBadFingerprintKey
	}
	return key, nil
}

func (s *SecretStore) DeleteFingerprintKey() error {
	if err := s.delete(fingerprintAccount); err != nil {
		return errors.New("keystore: could not delete fingerprint key: " + err.Error())
	}
	return nil
}

// Place names where the keys go, for messages: the Secret Service when secret-tool is
// installed (a failing one falls back to the file, with its own warning), else the file.
func (s *SecretStore) Place() string {
	if s.SecretTool != "" {
		return "the Secret Service"
	}
	return s.KeyFile
}

func (s *SecretStore) service() string {
	if s.Service != "" {
		return s.Service
	}
	return service
}

func (s *SecretStore) save(acct string, raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var toolErr error
	if s.SecretTool != "" {
		label := "DataShield agent " + acct
		_, stderr, err := s.secretTool([]byte(base64.StdEncoding.EncodeToString(raw)),
			"store", "--label="+label, "service", s.service(), "account", acct)
		if err == nil {
			return s.fileRemove(acct) // no copy left in the weaker place
		}
		toolErr = toolError(err, stderr)
	}
	if s.KeyFile == "" {
		if toolErr != nil {
			return toolErr
		}
		return errors.New("no place to keep the key (no Secret Service and no settings folder)")
	}
	created, err := s.filePut(acct, raw)
	if err != nil {
		return err
	}
	if created {
		why := "secret-tool is not installed"
		if toolErr != nil {
			why = "the Secret Service did not answer (" + toolErr.Error() + ")"
		}
		fmt.Fprintf(s.warn(), "datashield-agent: warning: %s, so the device keys are kept in %s, "+
			"protected only by its file permissions (0600). Install secret-tool (libsecret-tools) "+
			"with a running keyring and enroll again to keep them in the Secret Service.\n", why, s.KeyFile)
	}
	return nil
}

func (s *SecretStore) load(acct string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var toolErr error
	if s.SecretTool != "" {
		out, stderr, err := s.secretTool(nil, "lookup", "service", s.service(), "account", acct)
		switch {
		case err == nil && len(bytes.TrimSpace(out)) > 0:
			raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
			if derr != nil {
				return nil, errors.New("stored item is not valid")
			}
			return raw, nil
		case err == nil || notFound(err, stderr):
			// not in the Secret Service: maybe in the file
		default:
			toolErr = toolError(err, stderr)
		}
	}
	raw, err := s.fileGet(acct)
	if errors.Is(err, errItemNotFound) && toolErr != nil {
		return nil, toolErr
	}
	return raw, err
}

func (s *SecretStore) delete(acct string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.SecretTool != "" {
		if _, stderr, err := s.secretTool(nil, "clear", "service", s.service(), "account", acct); err != nil && !notFound(err, stderr) {
			return toolError(err, stderr)
		}
	}
	return s.fileRemove(acct)
}

func (s *SecretStore) warn() io.Writer {
	if s.Warn != nil {
		return s.Warn
	}
	return os.Stderr
}

func (s *SecretStore) secretTool(stdin []byte, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), secretToolTimeout)
	defer cancel()
	if s.run != nil {
		return s.run(ctx, stdin, args...)
	}
	// #nosec G204 -- secret-tool found on PATH; arguments are passed directly, never to a shell.
	cmd := exec.CommandContext(ctx, s.SecretTool, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, nil, errors.New("secret-tool gave no answer (the keyring may be locked)")
	}
	return out.Bytes(), errb.Bytes(), err
}

// notFound: secret-tool lookup and clear exit with 1 and print nothing when no item matches.
func notFound(err error, stderr []byte) bool {
	var ee interface{ ExitCode() int } // *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 1 && len(bytes.TrimSpace(stderr)) == 0
}

func toolError(err error, stderr []byte) error {
	msg := strings.TrimSpace(string(stderr))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg == "" {
		return errors.New("secret-tool: " + err.Error())
	}
	return errors.New("secret-tool: " + msg)
}

// The file: {"device-key": "<base64>", "fingerprint-key": "<base64>"}.

func (s *SecretStore) fileRead() (map[string]string, error) {
	m := map[string]string{}
	if s.KeyFile == "" {
		return m, nil
	}
	fi, err := os.Stat(s.KeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users (mode %o); run chmod 600 on it", s.KeyFile, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(s.KeyFile) // #nosec G304 -- the agent's own key file
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New(s.KeyFile + " is not valid")
	}
	return m, nil
}

func (s *SecretStore) fileGet(acct string) ([]byte, error) {
	m, err := s.fileRead()
	if err != nil {
		return nil, err
	}
	v, ok := m[acct]
	if !ok {
		return nil, errItemNotFound
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, errors.New("stored item is not valid")
	}
	return raw, nil
}

// filePut stores one key; created is true when the file did not exist before.
func (s *SecretStore) filePut(acct string, raw []byte) (created bool, err error) {
	m, err := s.fileRead()
	if err != nil {
		return false, err
	}
	_, statErr := os.Stat(s.KeyFile)
	created = errors.Is(statErr, fs.ErrNotExist)
	m[acct] = base64.StdEncoding.EncodeToString(raw)
	return created, s.fileWrite(m)
}

func (s *SecretStore) fileRemove(acct string) error {
	m, err := s.fileRead()
	if err != nil {
		return err
	}
	if _, ok := m[acct]; !ok {
		return nil
	}
	delete(m, acct)
	if len(m) == 0 {
		if err := os.Remove(s.KeyFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return s.fileWrite(m)
}

func (s *SecretStore) fileWrite(m map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(s.KeyFile), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.KeyFile), ".keys-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.KeyFile)
}
