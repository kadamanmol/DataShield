# DataShield device agent (M2)

A small Go program that runs on a Mac, enrolls the device with the DataShield control plane and
sends a signed heartbeat every 5 minutes. Finding AI tools and scanning folders come in M3 to M5.
Design: the "M2 design" section of the system design doc, and
`docs/product/features/ai-device-exposure.md`.

No third-party Go dependencies: only the standard library.

## Layout

| Path | What it does |
| --- | --- |
| `cmd/datashield-agent` | The command: `enroll`, `run`, `status`, `version` |
| `internal/devicetoken` | Signs short-lived EdDSA device tokens (2 min lifetime; the server allows 5) |
| `internal/keystore` | Keeps the Ed25519 key in the macOS login Keychain (`dev.datashield.agent`) |
| `internal/config` | Settings file `~/Library/Application Support/DataShield/agent.json` (no secrets, mode 0600) |
| `internal/client` | HTTP client for `/v1/devices/enroll` and `/v1/devices/heartbeat` |
| `internal/runner` | Enrollment and the heartbeat loop with back-off |
| `packaging/macos` | Per-user LaunchAgent and `install.sh` |
| `testdata/device_token_vector.json` | Token test vector shared with the backend test `test_device_token_contract.py` (a public RFC 8032 test key, never used for anything real) |

## How it behaves

- **Enroll:** makes a new key pair, sends only the public key with the one-time token, and saves
  the private key in the Keychain only after the server accepts it.
- **Run:** heartbeat now, then every 5 minutes. On network or server errors it waits 30 s, 1, 2,
  then 4 minutes (plus up to 10% jitter), then goes back to 5 minutes.
- **Revoked:** one 401 gets a retry after 30 s (a clock jump or server restart). A second 401 in a
  row stops the agent with a clean exit, so launchd does not restart it. Enroll again with a new
  token.

## Try it on your Mac

```sh
cd data-plane/agent
make test
make build-macos    # dist/datashield-agent-darwin-arm64 (Apple silicon) and -amd64 (Intel)
./dist/datashield-agent-darwin-arm64 enroll --server http://localhost:8000 --token dsenr_...
./dist/datashield-agent-darwin-arm64 status
./packaging/macos/install.sh ./dist/datashield-agent-darwin-arm64   # start at login
./packaging/macos/install.sh --uninstall
```

The token can also come from `DATASHIELD_ENROLLMENT_TOKEN`, which keeps it out of shell history.
Plain `http://` is accepted only for localhost.

## Signing

Builds are unsigned for now, which is fine on your own Mac (`install.sh` clears the download
quarantine flag on its own copy). Before anyone else installs the agent, it needs a Developer ID
signature and Apple notarization, which need a paid Apple Developer membership.

## Known gaps

- Only macOS has a key store; other platforms build but cannot enroll.
- Discovery (`internal/discovery`) and the scanner (`internal/secrets`) are built but not yet called by `run`.
