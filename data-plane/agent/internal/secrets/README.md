# Secret scanner (`internal/secrets`, milestone M4)

Finds secrets in files under the folders that AI tools on the device can reach.
It reports where a secret is and which rule found it, never the value.

```go
findings, err := secrets.Scan(ctx, roots, secrets.Options{FingerprintKey: perDeviceKey})
```

Each `Finding` has `path`, `line` (1-based), `rule_id`, `fingerprint` and `severity`.
The fingerprint is `hex(HMAC-SHA256(FingerprintKey, rule_id + ":" + value))`: the same
secret gives the same fingerprint on one device, but it can't be reversed or compared
across devices without the key. `Scan` fails if the key is empty. The value is never
stored in a finding, logged or put in an error. Buffers that held a private key body are
zeroed after use.

## Rules

Rules live in [`rules.json`](rules.json) (embedded, `"version": 1`). The regexes were
written for this project from the vendors' documented token formats; no third-party rule
set was copied. `secrets.Rules()` lists id, description and severity.

| Rule id | Severity | Matches |
|---|---|---|
| `aws-access-key-id` | medium | `AKIA` / `ASIA` + 16 base32 characters |
| `aws-secret-access-key` | high | 40-character key assigned to an `aws_secret_access_key`, `AWS_SECRET_ACCESS_KEY`, `aws_secret_key` or `SecretAccessKey` name on the same line |
| `github-token` | high | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 or more characters; `github_pat_` + 60 or more |
| `slack-token` | high | `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `xoxs-` tokens |
| `stripe-secret-key` | high | `sk_live_`, `rk_live_` (test keys `sk_test_` are not reported) |
| `openai-api-key` | high | `sk-proj-`, `sk-svcacct-`, `sk-admin-`, and legacy `sk-` keys with the `T3BlbkFJ` marker |
| `anthropic-api-key` | high | `sk-ant-api..-`, `sk-ant-admin..-` |
| `private-key` | high | PEM `-----BEGIN … PRIVATE KEY-----` block (RSA, DSA, EC, OpenSSH, PKCS#8, encrypted, PGP), reported at the BEGIN line |
| `gcp-service-account-key` | high | `"private_key"` in a JSON file that also has `"type": "service_account"`; replaces the `private-key` finding on that line |
| `generic-secret-assignment` | medium | `NAME=value` or `name: value` where the name contains password, passwd, secret, token or api_key and the value is 16+ characters with Shannon entropy >= 3.5 bits per character |

Token rules require a clean boundary (no letter, digit, `_` or `-` right before or after),
so a token inside a longer string is not reported. The generic rule never looks inside a
value that a specific rule already matched (even one rejected as a placeholder), so
`GITHUB_TOKEN=ghp_…` is one `github-token` finding, not two.

## What is skipped

Values (not reported):

- Placeholders: containing (any case) `xxxx`, `example`, `your`, `placeholder`,
  `changeme`, `change_me`, `redacted`, `...`, `<`, `>`, `${`, `{{`, `12345678`,
  `abcdefgh`; or 6 or more identical characters in a row. Values longer than 256
  characters (key bodies) are checked case-sensitively (lower and upper case) so random
  base64 does not hit a word by chance. This includes the AWS documentation examples.
- Private keys whose body is shorter than 64 base64 characters (e.g. `...` in docs).
- `generic-secret-assignment` only: values that look like references rather than
  secrets: starting with `$`, `%`, `/`, `./`, `../`, `~`, `http://`, `https://`;
  containing `getenv`, `environ`, `(`, `)`, `[`, `]`; dotted names
  (`process.env.X`); `CONSTANT_NAMES`; `snake_case_words` without digits. Values stop at
  whitespace, a quote, `#`, `,` or `;`, so passphrases with spaces are not caught.
- Values below a rule's `min_entropy` (AWS secret key 3.0, Slack 3.0, generic 3.5).

Files and folders:

- Symlinks inside a root are not followed. A root that is itself a symlink to a folder
  is walked (that is the folder the AI tool reaches); paths keep the root's name.
- `SkipDirs` (default `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`,
  `Library/Caches`; an entry matches a folder whose path ends with it). A root itself is
  never skipped. `nil` means the defaults; an empty slice skips nothing.
- Files larger than `MaxFileBytes` (default 1 MiB), non-regular files, and binary files
  (a NUL byte in the first 8 KiB).
- The rest of a file after a line longer than 1 MiB (findings before it are kept).
- A file or folder already scanned from another root (matched by device and inode, so
  hard links count as the same file).
- Unreadable files and folders and missing roots, silently.

## Output

Sorted by path, line, rule id (then fingerprint). The same (path, rule, fingerprint) is
reported once, at its first line. On context cancellation `Scan` returns what it found
so far together with `ctx.Err()`.
