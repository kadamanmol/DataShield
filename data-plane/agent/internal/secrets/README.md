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

`secrets.ScanText(text)` runs the same content rules over text that is not a file (the MCP
proxy's tool calls) and returns each match's rule, severity and byte offsets, for redaction;
file-name rules, place-based severities and source-file checks do not apply there. Each rule
also has a short `title` ("GitHub token") for messages such as the proxy's block error.

## Rules

Rules live in [`rules.json`](rules.json) (embedded, `"version": 5`). The regexes were
written for this project from the vendors' documented token formats; no third-party rule
set was copied. `secrets.Rules()` lists id, description and severity.

| Rule id | Severity | Matches |
|---|---|---|
| `aws-access-key-id` | medium | `AKIA` / `ASIA` + 16 upper-case letters or digits (AWS issues base32, `A-Z2-7`; the wider `A-Z0-9` also catches keys written by tools and fixtures that use it, at no real false-positive cost) |
| `aws-secret-access-key` | high | 40-character key assigned to an `aws_secret_access_key`, `AWS_SECRET_ACCESS_KEY`, `aws_secret_key` or `SecretAccessKey` name on the same line |
| `github-token` | high | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 or more characters; `github_pat_` + 60 or more |
| `slack-token` | high | `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `xoxs-` tokens |
| `stripe-secret-key` | high | `sk_live_`, `rk_live_` (test keys `sk_test_` are not reported) |
| `openai-api-key` | high | `sk-proj-`, `sk-svcacct-`, `sk-admin-`, and legacy `sk-` keys with the `T3BlbkFJ` marker |
| `anthropic-api-key` | high | `sk-ant-api..-`, `sk-ant-admin..-` |
| `private-key` | high | PEM `-----BEGIN … PRIVATE KEY-----` block (RSA, DSA, EC, OpenSSH, PKCS#8, encrypted, PGP), reported at the BEGIN line |
| `gcp-service-account-key` | high | `"private_key"` in a JSON file that also has `"type": "service_account"`; replaces the `private-key` finding on that line |
| `card-number` | high | 13 to 19 digits with a card prefix (Visa, Mastercard, American Express, Discover, RuPay, Diners Club, JCB), a valid Luhn check, printed whole or in card groups, with a card word (card, debit, credit, visa, rupay, expiry, CVV…) on the line or the two before; published test cards are `low` |
| `aadhaar-number` | high | 12 digits (first 2 to 9, optionally 4-4-4) with a valid Verhoeff check and Aadhaar, UIDAI or Government of India nearby |
| `passport-mrz` | high | The second machine-readable line of a passport page (44 characters) after a first line starting `P`, with valid check digits; replaces `passport-number` on that line |
| `pan-number` | medium | Indian PAN (`AAAPA9999A`, 4th letter a holder type) with PAN or Income Tax nearby |
| `passport-number` | medium | A letter and 7 digits with "passport" nearby |
| `sensitive-file-name` | low | An image, PDF or office file named like an ID document, a card or a bank statement; only the name is read (line 1), even for files too large or binary to scan |
| `generic-secret-assignment` | medium | `NAME=value` or `name: value` where the name contains password, passwd, secret, token or api_key and the value is 16+ characters with Shannon entropy >= 3.5 bits per character |

Token rules require a clean boundary (no letter, digit, `_` or `-` right before or after),
so a token inside a longer string is not reported. The generic rule never looks inside a
value that a specific rule already matched (even one rejected as a placeholder), so
`GITHUB_TOKEN=ghp_…` is one `github-token` finding, not two.

## What is skipped

Values (not reported):

- Placeholders. The checks look at the shape of the whole value, never at an arbitrary
  substring, because real keys are random and a short word turns up inside random text
  by chance (with the old substring check, about 1 random key in 4,000 of 150
  characters was dropped). A value is a placeholder when:
  - it contains (any case) `example`, `placeholder`, `changeme`, `change_me` or
    `redacted`: 7 letters or more, so random text never holds them by chance. This
    covers the AWS documentation keys (`…EXAMPLE`, `…EXAMPLEKEY`);
  - `your` or `xxxx` stands as a word of its own: a segment between non-alphanumeric
    characters (`your_api_key`, `xxxx-xxxx`), the start of a one-case segment
    (`YOURAPIKEY`), or a part of a camelCase segment (`YourApiKey`; only segments with at
    most a third upper-case letters count as camelCase, random text has about 40%);
  - it holds template syntax `${` or `{{`; starts or ends with `...`, or has `...`
    between key characters (`sk-proj-abc...xyz`; key alphabets never hold `.`); or a one-case
    word in angle brackets makes up at least half of it (`<your-api-key>`);
  - it has 8 identical characters in a row (12 for digits: random digit groups such as
    Slack ids hold 8 identical digits about once in 400,000), or at least half of its
    characters sit in runs of 4+ identical or consecutive characters (`xxxx-xxxx`,
    `1234567890abcdef`, `abcdefghijkl`).

  Values longer than 256 characters (key bodies) are checked only for the long words (in
  lower or upper case), template syntax and the repetitive shapes.
  `TestFiltersKeepRandomValues` draws 20,000 random values in every rule's shape and
  checks that none is dropped (`DATASHIELD_FILTER_DRAWS` for more).
- Private keys whose body is shorter than 64 base64 characters (e.g. `...` in docs).
- `generic-secret-assignment` only: values that look like references rather than
  secrets: `$VAR`, `${…}`, `$(…)`, `%VAR%`; file paths (`/`, `./`, `../`, `~/` followed
  by a lower-case folder name); `http://`, `https://`; containing `getenv`, `environ`,
  `(`, `)`, `[`, `]`; dotted names whose every part reads like code
  (`process.env.X`, `config.apiKey`); `CONSTANT_NAMES` with an underscore;
  `snake_case_words` without digits. A shell or path reference with a long random part
  (16+ characters mixing upper case, lower case and digits) is not a reference, so
  random base64 starting with `/`, JWTs and upper-case random keys are still reported. Values stop at
  whitespace, a quote, `#`, `,` or `;`, so passphrases with spaces are not caught.
- Values below a rule's `min_entropy` (AWS secret key 3.0, Slack 3.0, generic 3.5).
- `generic-secret-assignment` only (`reject_code_values`, from false alarms in public
  code during the M6 check):
  - an unquoted value in a source file (`.py`, `.ts`, `.js`, `.go`, `.java` and other
    languages, `codeExtensions`): a variable or an expression, because a hard-coded secret
    is a string literal. `.env`, shell, YAML, JSON and other files need no quotes;
  - a code name: `startingRouteToken`, `V1LocalObjectReference`, `snake_case_name`,
    `_private_name`, `config.remote?.token`, `{setApiKeyDraft}`, `NAME%dEND`. camelCase
    and PascalCase count only when every word reads like a word (vowels, no five
    consonants in a row, 4.5 letters on average, digits only at the end);
  - two or more plain words joined by `-`, `_`, `.`, `:` or `@` (`moa-virtual-provider`,
    `x-raft-bridge-token`, `urn:ietf:params:oauth:token-type:access_token`), or a
    relative path of lower-case words (`src/app/tokens`). A password made only of words
    (`correct-horse-battery`) is not found by this rule;
  - a value with non-ASCII letters (translated interface text);
  - a setting whose name ends in `fingerprint`, `hash`, `checksum` or `digest`
    (`secret_fingerprint`, `token_hash`), which holds a hash of a secret
    (`reject_name_suffixes` on the name in `name_group`).

  `TestCodeValueChecksKeepRandomValues` draws random values in six alphabets (alphanumeric,
  with symbols, base64, base64url, hex, lower case with digits; 16 to 64 characters) and
  checks that none is dropped; at 3 million draws per alphabet, 1 of 18 million was.
  `TestBroadRuleSkipsPublicCodeFalseAlarms` holds 40 lines from public code.

### Cards and ID documents

The card and ID rules (`documents.go`) check more than a regex can: check digits (Luhn,
Verhoeff, the passport MRZ digits), card prefixes and lengths, and a context word that must
start a word on the same line or one of the two lines before (`context_keywords`,
`context_lines`; words of three letters or fewer, like `pan` and `cvv`, must be whole
words). The fingerprint is made from the digits only, so a card written with or without
spaces is one card. Example IDs with all-same or counting digits (`A1234567`) are skipped.
`TestNoDocumentsWithoutContext` checks that 20,000 lines of valid card and Aadhaar numbers
without a context word give nothing. Photos are not read yet: only their names are
checked.

### PDF, Word and Excel files

The text of `.pdf`, `.docx`/`.docm` and `.xlsx`/`.xlsm` files is read by
[`internal/doctext`](../doctext/README.md) and every rule runs on it, so a card number in a
bank statement or an API key in a handover document is found like one in a text file. A
finding's `line` is the page (PDF), the paragraph or table row (Word), or the sheet row
(Excel); the dashboard shows "page 2", "paragraph 3" or "row 5". A Word table row and an
Excel row are one line, with each Excel cell written after its column's heading
(`Card number 4111…`), so the card and ID rules see their context word.

These files are read up to 25 MiB each, not 1 MiB, with caps on the text kept (4 MiB) and on
decompressed data (64 MiB), so a crafted file can't use up memory. Encrypted, damaged and
scanned (image-only) files give no text and are skipped quietly; old `.doc`/`.xls` files
are not read. `"skip_documents": true` in the settings file turns document reading off
(`Options.SkipDocuments`); file names are still checked.

`TestOfficeDocuments` plants cards, IDs and a key in the three formats, including a PDF
over 1 MiB, with an invoice, a contacts sheet and meeting notes as look-alikes. On 511
documents made from real text (300 PDFs, 150 Word files, 60 sheets of 3,000 rows of
phone numbers and 16-digit order ids, one 21 MB PDF) the scan found nothing and took
about 5 seconds.

### Severity by place

Where a file sits changes some severities (`severity.go`, from the second M6 rescan):

- `generic-secret-assignment` findings are `high` in AI-tool login files under
  `Options.Home` (`.codex/auth.json`, `.hermes/auth.json`, `.claude/.credentials.json`,
  `.gemini/oauth_creds.json`, `.qwen/oauth_creds.json`) and in files named `.env` or
  `.env.<stage>` (`.env.local`, `.env.production`). `.env.example`, `.env.sample`,
  `.env.template` and `.env.dist` keep `medium`.
- Every finding in Jupyter's runtime folder (`Library/Jupyter/runtime`,
  `.local/share/jupyter/runtime` under `Options.Home`) is `low`: those tokens open a
  local server and stop working when it closes.
- Project tests and docs (below) come first, so a `.env` under `tests/` keeps their rules.

### Tests and docs in code projects

A file under a folder named `test`, `tests`, `__tests__`, `spec`, `fixtures`, `testdata`,
`docs`, `examples`, `samples`, `i18n` or `locales`, or named like `test_*.py`,
`*_test.go`, `*.test.ts` or `*.spec.js`, counts as a test or docs file only when a folder
above it (up to `Options.Home`) holds `.git`, `package.json`, `pyproject.toml`, `go.mod`
or `Cargo.toml`. Personal notes are not covered, because people paste real keys into them.
In those files `generic-secret-assignment` is off and the other rules report `low`, except
`private-key` and `gcp-service-account-key`, which keep their severity.

Files and folders:

- Symlinks inside a root are not followed. A root that is itself a symlink to a folder
  is walked (that is the folder the AI tool reaches); paths keep the root's name.
- Folders that `Options.SkipDirs` and `ExtraSkipDirs` name (an entry matches a folder
  whose path ends with it). `SkipDirs: nil` means the defaults below; an empty slice skips
  nothing (not even `.git`). A root itself is never skipped. `Options.OnSkip` is called
  for each skipped folder with its reason.
- Default folders (`skip.go`), when `SkipDirs` is nil. They hold code someone else wrote
  that a package manager, editor, app or SDK put there, and most of the files on a
  developer's Mac:
  - anywhere: `.git`, `__pycache__` (housekeeping), and `node_modules`, `.venv`, `venv`,
    `site-packages`, `dist-packages` (downloaded code);
  - under `Options.Home`, on every system: Python's `.local/share/uv`,
    `.local/pipx/venvs`, `.pyenv/versions`, `anaconda3/pkgs`, `miniconda3/pkgs`,
    `.conda/pkgs`; the caches `.cache/uv`, `.cache/pip`, `.cache/pypoetry`,
    `.cache/huggingface/hub`, `.cache/go-build`, `.cache/ms-playwright`, `.npm`,
    `.pnpm-store`, `.yarn/cache`, `go/pkg/mod`, `.cargo/registry`, `.rustup`,
    `.gradle/caches`, `.m2/repository`; `.lmstudio/extensions`; AI tools'
    plugin downloads and installed code `.codex/.tmp`, `.claude/plugins/marketplaces`,
    `.claude/plugins/cache`, `.hermes/hermes-agent` (their settings and login files are
    still scanned);
  - under `Options.Home`, per system: on macOS `Library/Caches` and the SDKs
    `Library/Android/sdk`, `Library/Arduino15/packages`, `Library/Developer`; on Linux
    all of `.cache` (XDG: caches only), `.local/share/Trash`, the snap and flatpak app
    folders `snap`, `.var/app`, `.local/share/flatpak`, and `Android/Sdk`; on Windows
    `AppData/Local/Temp`, all of `.cache`, the package caches under `AppData/Local`
    (`npm-cache`, `pip/Cache`, `uv/cache`, `pypoetry/Cache`, `go-build`, `Yarn/Cache`,
    `pnpm/store`, `pnpm-cache`, `ms-playwright`, `NuGet`), `.nuget/packages`, `scoop/apps`,
    `scoop/cache`, installed programs `AppData/Local/Programs` and
    `AppData/Local/Microsoft/WindowsApps`, and `AppData/Local/Android/Sdk`. Windows
    compares these names without case;
  - editor extensions: `<home>/.<editor>/extensions` when it holds `extensions.json`
    (VS Code, Cursor, Windsurf, Antigravity and other forks);
  - browser extension code under the browsers' profile folders (macOS `Library/Application
    Support`, Linux `.config` and `.mozilla`, Windows `AppData/Local` and
    `AppData/Roaming`): an `Extensions` folder
    next to a Chromium profile's `Preferences` file (Chrome, Brave, Edge, Arc, Vivaldi,
    Chromium), or an `extensions` folder next to a Firefox profile's `prefs.js`.
    Extension storage (`Local Extension Settings`) is scanned, because extensions keep
    tokens there.

  On macOS the rest of `.cache` (`.cache/huggingface/token`) is scanned; `.config`, `.ssh`,
  `.aws`, `.android`, `Library/Containers`, `Library/Application Support` and
  `AppData/Roaming` are scanned everywhere, because real keys live there. Without `Home`,
  only the "anywhere" names (and on macOS `Library/Caches`) are skipped.
- Files larger than `MaxFileBytes` (default 1 MiB), non-regular files, and binary files
  (a NUL byte in the first 8 KiB). PDF, Word and Excel files are read instead (above).
- The rest of a file after a line longer than 1 MiB (findings before it are kept).
- A file or folder already scanned from another root (matched by device and inode, so
  hard links count as the same file).
- Unreadable files and folders and missing roots, silently.

## Tests against the device fixture

`TestFixtureSeeds` builds the M6 fake home folder
(`synthetic-environment/device/build_fixture.py`, needs `python3`; skipped without it)
for seeds 1–25 and 42, scans every folder in its `expected.json` reach with the fake home
as `Options.Home`, and checks that every expected finding is reported at its line (and at
its severity, when `expected.json` gives one), that nothing else is reported outside
`may_report`, and that nothing is reported under a `must_not_report` path. Set
`DATASHIELD_FIXTURE_SEEDS=500` for a longer run.

## AI checks (`aicheck.go`)

With `Options.AI` set (the runner sets it when the `datashield-ml` helper reports Apple's
on-device model as available), two checks run alongside the rules:

- **A2, unclear secrets:** a broad-rule (`generic-secret-assignment`) finding that is still
  `medium` after the place and project rules goes to the model with the setting name, the path
  under home, and up to three lines before and after. The found value is replaced by its
  shape (`<24 letters and digits>`, plus a placeholder word such as `"example"` when the value
  holds one); every other assigned secret-looking value and every token of 16 or more
  characters (apart from lower-case names like `other_secret_key`) is shown by its shape too.
  `example` or `test` lowers the finding to `low` with `AINote: "likely-example"`. Known
  formats, cards and IDs, and `high` findings, are never sent.
- **A1, confidential documents:** `.txt`, `.md`, `.markdown`, `.rtf`, `.csv` and PDF, Word and
  Excel files outside code projects, with at least 200 characters of text, get a label from
  their name and first 6,000 characters. A high-confidence label becomes a `confidential-*`
  finding on line 1 (`payroll`, `medical`, `personal-data`: high; `legal`, `hr`, `financial`,
  `business`: medium) with `AINote: "ai-label"`. The fingerprint is keyed over the text's hash.

Limits per scan: 200 reviews, 300 labels, 10 minutes. Answers are cached in
`Options.AICachePath` (mode 0600; a label by path, size, change time and text hash; a review
by path and fingerprint), so unchanged files aren't asked again. An error or a timeout keeps the
rule result. Tests use a stand-in model (`aicheck_test.go`, `TestFixtureWithAI`).

## Photos and scanned PDFs (`photos.go`, sensitive files step 3)

With `Options.Vision` set (the runner sets it when `datashield-vision` starts), photos
(`.jpg`, `.jpeg`, `.png`, `.heic`, `.heif`, `.webp`, `.tif`, `.tiff`) up to 25 MB and PDFs
with no text layer (first 3 pages) are read by the helper, and every rule runs on the lines
it returns. A photo's findings are on line 1; a scanned PDF's, on their page. When an expiry
date (`09/29`) is on the picture, a line with a number in groups of four gets the card context,
so a card's face counts without the word "card"; a grouped number without an expiry does not.
`*.photoslibrary` is skipped (`SkipPhotoLibrary`); `CountPhotos` counts what it holds.
Limits per scan: 2,000 new photos or PDFs, 30 minutes; `OnPhotosDeferred` gets the number left.
`Options.PhotoCachePath` keeps each picture's findings (never its text). Tests use stand-in
readers (`photos_test.go`, `TestFixtureWithPhotos`); `TestRealVisionFixture` uses the real
helper on a Mac.

## Output

Sorted by path, line, rule id (then fingerprint). The same (path, rule, fingerprint) is
reported once, at its first line. On context cancellation `Scan` returns what it found
so far together with `ctx.Err()`.
