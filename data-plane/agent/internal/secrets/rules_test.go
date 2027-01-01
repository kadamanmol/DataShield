package secrets

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The rule ids fixed in the shared interface; other packages and the backend rely on them.
var wantRuleIDs = []string{
	"aws-access-key-id", "aws-secret-access-key", "github-token", "slack-token",
	"stripe-secret-key", "openai-api-key", "anthropic-api-key", "private-key",
	"gcp-service-account-key", "card-number", "aadhaar-number", "passport-mrz", "pan-number",
	"passport-number", "sensitive-file-name", "generic-secret-assignment",
}

func TestRulesMatchInterface(t *testing.T) {
	var got []string
	for _, r := range Rules() {
		got = append(got, r.ID)
		if r.Description == "" {
			t.Errorf("%s: empty description", r.ID)
		}
		if r.Title == "" || r.Title == r.ID || len(r.Title) > 64 {
			t.Errorf("%s: title %q must be a short name of its own", r.ID, r.Title)
		}
		switch r.Severity {
		case "high", "medium", "low":
		default:
			t.Errorf("%s: severity %q", r.ID, r.Severity)
		}
	}
	if !reflect.DeepEqual(got, wantRuleIDs) {
		t.Fatalf("rule ids = %v, want %v", got, wantRuleIDs)
	}
	if RulesVersion != 5 {
		t.Fatalf("RulesVersion = %d, want 5", RulesVersion)
	}
}

func TestLoadRulesRejectsBadFiles(t *testing.T) {
	bad := []string{
		`{"version": 0, "rules": []}`,
		`{"version": 1, "rules": [{"id": "a", "description": "d", "severity": "urgent", "regex": "x"}]}`,
		`{"version": 1, "rules": [{"id": "a", "description": "d", "severity": "high", "regex": "("}]}`,
		`{"version": 1, "rules": [{"id": "a", "description": "d", "severity": "high", "regex": "x", "secret_group": 2}]}`,
		`{"version": 1, "rules": [{"id": "a", "description": "d", "severity": "high", "regex": "x", "unknown": 1}]}`,
		`{"version": 1, "rules": [{"id": "a", "description": "d", "severity": "high", "regex": "x", "supersedes": ["b"]}]}`,
		`{"version": 1, "rules": [{"id": "a", "description": "d", "severity": "high", "regex": "x"}, {"id": "a", "description": "d", "severity": "high", "regex": "y"}]}`,
	}
	for _, b := range bad {
		if _, _, err := loadRules([]byte(b)); err == nil {
			t.Errorf("loadRules accepted %s", b)
		}
	}
}

type ruleCase struct {
	rule    string
	name    string
	content string
	want    []string // rule ids expected in the file, in order
	file    string   // file name; "" = a .txt name
}

func ruleCases(f fakeSecrets) []ruleCase {
	g := newGen(99)
	cases := []ruleCase{
		// aws-access-key-id
		{"aws-access-key-id", "positive", "aws_access_key_id = " + f.awsID + "\n", []string{"aws-access-key-id"}, ""},
		{"aws-access-key-id", "temporary ASIA", "id: " + "AS" + "IA" + g.s(upper32, 16) + "\n", []string{"aws-access-key-id"}, ""},
		// The fixture (and some real-world tools) use the full A-Z0-9 alphabet, not just base32.
		{"aws-access-key-id", "digits 0 1 8 9", "AWS_ACCESS_KEY_ID=" + "AK" + "IA" + "Q0W1E8R9" + g.s(upperDigits, 8) + "\n", []string{"aws-access-key-id"}, ""},
		{"aws-access-key-id", "placeholder word inside random text", "AWS_ACCESS_KEY_ID=" + "AK" + "IA" + "Q7" + "YOUR" + "Z3" + "MK2PQ7RT" + "\n", []string{"aws-access-key-id"}, ""},
		{"aws-access-key-id", "all X", "AWS_ACCESS_KEY_ID=" + "AK" + "IA" + strings.Repeat("X", 16) + "\n", nil, ""},
		{"aws-access-key-id", "documented example", "aws_access_key_id = " + "AK" + "IA" + "IOSFODNN7" + "EXAMPLE" + "\n", nil, ""},
		{"aws-access-key-id", "inside a longer token", "x" + f.awsID + "\n", nil, ""},
		// aws-secret-access-key
		{"aws-secret-access-key", "positive", "aws_secret_access_key = " + f.awsSecret + "\n", []string{"aws-secret-access-key"}, ""},
		{"aws-secret-access-key", "env style", "export AWS_SECRET_ACCESS_KEY=\"" + f.awsSecret + "\"\n", []string{"aws-secret-access-key"}, ""},
		{"aws-secret-access-key", "no name nearby", "value " + f.awsSecret + "\n", nil, ""},
		{"aws-secret-access-key", "documented example", "aws_secret_access_key = " + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY" + "\n", nil, ""},
		// 41 characters is not an AWS secret key, but it is still a high-entropy secret assignment.
		{"aws-secret-access-key", "41 chars", "aws_secret_access_key = " + f.awsSecret + "Q\n", []string{"generic-secret-assignment"}, ""},
		// github-token
		{"github-token", "classic", "GITHUB_TOKEN=" + f.githubClassic + "\n", []string{"github-token"}, ""},
		{"github-token", "fine-grained", "token: " + f.githubPAT + "\n", []string{"github-token"}, ""},
		{"github-token", "placeholder", "token: " + "gh" + "p_" + strings.Repeat("x", 36) + "\n", nil, ""},
		{"github-token", "placeholder words inside random text", "token: " + "gh" + "p_" + "aB3x" + "your" + "Q9zT" + "Kq7" + "xxxx" + "Zp2" + g.s(alnum, 18) + "\n", []string{"github-token"}, ""},
		{"github-token", "too short", "id: " + "gh" + "p_" + g.s(alnum, 20) + "\n", nil, ""},
		// slack-token
		{"slack-token", "bot token", "SLACK=" + f.slack + "\n", []string{"slack-token"}, ""},
		{"slack-token", "placeholder", "SLACK=" + "xo" + "xb-your-bot-token-here" + "\n", nil, ""},
		// stripe-secret-key
		{"stripe-secret-key", "live key", "stripe.api_key = '" + f.stripe + "'\n", []string{"stripe-secret-key"}, ""},
		{"stripe-secret-key", "test key not reported", "key = " + "sk" + "_test_" + g.s(alnum, 24) + "\n", nil, ""},
		{"stripe-secret-key", "all zeros", "key = " + "sk" + "_live_" + strings.Repeat("0", 24) + "\n", nil, ""},
		// openai-api-key
		{"openai-api-key", "project key", "OPENAI_API_KEY=" + f.openaiProj + "\n", []string{"openai-api-key"}, ""},
		{"openai-api-key", "legacy key", "openai.api_key = \"" + f.openaiLegacy + "\"\n", []string{"openai-api-key"}, ""},
		{"openai-api-key", "placeholder", "OPENAI_API_KEY=" + "sk-" + "proj-<your-key-goes-here-please>" + "\n", nil, ""},
		{"openai-api-key", "anthropic key is not openai", "k=" + f.anthropic + "\n", []string{"anthropic-api-key"}, ""},
		// anthropic-api-key
		{"anthropic-api-key", "positive", "ANTHROPIC_API_KEY=" + f.anthropic + "\n", []string{"anthropic-api-key"}, ""},
		{"anthropic-api-key", "truncated in docs", "ANTHROPIC_API_KEY=" + "sk-" + "ant-api03-..." + "\n", nil, ""},
		// private-key
		{"private-key", "RSA block", "notes\n" + f.pemFile("RSA"), []string{"private-key"}, ""},
		{"private-key", "OpenSSH block", f.pemFile("OPENSSH"), []string{"private-key"}, ""},
		{"private-key", "PKCS8 block", f.pemFile(""), []string{"private-key"}, ""},
		{"private-key", "inline JSON without service account", f.gcpJSON(false), []string{"private-key"}, ""},
		{"private-key", "docs with dots", pemBegin("RSA") + "\n...\n" + pemEndLine("RSA") + "\n", nil, ""},
		{"private-key", "public key", "-----BEGIN PUBLIC KEY-----\n" + strings.Join(f.pemBody, "\n") + "\n-----END PUBLIC KEY-----\n", nil, ""},
		// gcp-service-account-key
		{"gcp-service-account-key", "key file", f.gcpJSON(true), []string{"gcp-service-account-key"}, ""},
		{"gcp-service-account-key", "placeholder key", "{\"type\": \"service_account\", \"private_key\": \"" + pemBegin("") + `\n...\n` + pemEndLine("") + "\"}\n", nil, ""},
		// generic-secret-assignment
		{"generic-secret-assignment", "password", "DB_PASSWORD=" + f.genericValue + "\n", []string{"generic-secret-assignment"}, ""},
		{"generic-secret-assignment", "yaml api_key", "  api_key: \"" + f.genericValue + "\"\n", []string{"generic-secret-assignment"}, ""},
		{"generic-secret-assignment", "placeholder", "API_TOKEN=your_api_key_goes_here\n", nil, ""},
		{"generic-secret-assignment", "angle placeholder", "API_KEY=<your-anthropic-api-key>\n", nil, ""},
		{"generic-secret-assignment", "upper-case random key", "API_KEY=" + g.s(upperDigits, 32) + "\n", []string{"generic-secret-assignment"}, ""},
		{"generic-secret-assignment", "JWT-like token", "ACCESS_TOKEN=" + "ey" + g.s(alnum, 34) + "." + "ey" + g.s(alnum, 60) + "." + g.s(alnum, 43) + "\n", []string{"generic-secret-assignment"}, ""},
		{"generic-secret-assignment", "base64 starting with a slash", "SECRET=/" + g.s(alnum, 6) + "/" + g.s(b64, 30) + "\n", []string{"generic-secret-assignment"}, ""},
		{"generic-secret-assignment", "file path", "TOKEN_FILE_PASSWORD=/run/secrets/db_password_v2\n", nil, ""},
		{"generic-secret-assignment", "variable reference", "PASSWORD=${DB_PASSWORD_FROM_THE_ENV}\n", nil, ""},
		{"generic-secret-assignment", "code reference", "token = process.env.GITHUB_TOKEN_VALUE\n", nil, ""},
		{"generic-secret-assignment", "low entropy", "PASSWORD=passwordpasswordpassword\n", nil, ""},
		{"generic-secret-assignment", "too short", "SECRET=" + g.s(alnum, 12) + "\n", nil, ""},
		{"generic-secret-assignment", "url", "TOKEN_URL=https://auth.example.org/oauth/token/v2\n", nil, ""},
		{"generic-secret-assignment", "name without a secret word", "DB_HOST=" + f.genericValue + "\n", nil, ""},
		// specific rules win over the generic one on the same value
		{"generic-secret-assignment", "github token in env var", "GITHUB_TOKEN=" + f.githubClassic + "\n", []string{"github-token"}, ""},
		{"generic-secret-assignment", "placeholder github token in env var", "GITHUB_TOKEN=" + "gh" + "p_" + strings.Repeat("x", 36) + "\n", nil, ""},
	}
	return append(cases, documentCases()...)
}

// documentCases: payment cards and ID documents (documents.go). Values are made at run time
// with valid check digits; none is a real card or document.
func documentCases() []ruleCase {
	d := newDocGen(7)
	visa := d.card("4", 16)
	amex := d.card("37", 15)
	rupay := d.card("6521", 16)
	aadhaar := d.aadhaar()
	badAadhaar := aadhaar[:11] + string('0'+(aadhaar[11]-'0'+1)%10)
	l1, l2 := d.mrz()
	badL2 := l2[:43] + string('0'+(l2[43]-'0'+1)%10)
	return []ruleCase{
		{"card-number", "spaced with a card word", "Card number: " + spaced(visa, 4, 4, 4, 4) + "\n", []string{"card-number"}, ""},
		{"card-number", "word on the line before", "Debit card\n" + visa + "\n", []string{"card-number"}, ""},
		{"card-number", "Amex groups", "amex " + spaced(amex, 4, 6, 5) + "\n", []string{"card-number"}, ""},
		{"card-number", "RuPay", "rupay: " + rupay + "\n", []string{"card-number"}, ""},
		{"card-number", "in a JSON field", "{\"cardNumber\": \"" + visa + "\"}\n", []string{"card-number"}, ""},
		{"card-number", "no card word", "order " + visa + " shipped\n", nil, ""},
		{"card-number", "bad check digit", "card: " + visa[:15] + string('0'+(visa[15]-'0'+1)%10) + "\n", nil, ""},
		{"card-number", "no card prefix", "card ref " + d.luhn("9", 16) + "\n", nil, ""},
		{"card-number", "mixed separators", "card " + visa[:4] + "-" + visa[4:8] + " " + visa[8:12] + " " + visa[12:] + "\n", nil, ""},
		{"card-number", "part of a longer number", "card id 9" + visa + "\n", nil, ""},
		{"card-number", "word inside another word", "discard " + visa + "\n", nil, ""},
		{"aadhaar-number", "spaced", "Aadhaar No: " + spaced(aadhaar, 4, 4, 4) + "\n", []string{"aadhaar-number"}, ""},
		{"aadhaar-number", "Government of India above", "Government of India\nName\n" + aadhaar + "\n", []string{"aadhaar-number"}, ""},
		{"aadhaar-number", "bad check digit", "aadhaar " + badAadhaar + "\n", nil, ""},
		{"aadhaar-number", "no context", "invoice " + spaced(aadhaar, 4, 4, 4) + "\n", nil, ""},
		{"pan-number", "with PAN", "PAN: " + d.pan() + "\n", []string{"pan-number"}, ""},
		{"pan-number", "income tax above", "INCOME TAX DEPARTMENT\n" + d.pan() + "\n", []string{"pan-number"}, ""},
		{"pan-number", "no context", "ref " + d.pan() + "\n", nil, ""},
		{"pan-number", "pan inside a word", "company " + d.pan() + "\n", nil, ""},
		{"passport-number", "with passport", "Passport No: " + d.passport() + "\n", []string{"passport-number"}, ""},
		{"passport-number", "no context", "ticket " + d.passport() + "\n", nil, ""},
		{"passport-mrz", "two lines", "Passport\n" + l1 + "\n" + l2 + "\n", []string{"passport-mrz"}, ""},
		{"passport-mrz", "bad composite check", l1 + "\n" + badL2 + "\n", nil, ""},
		{"passport-mrz", "second line alone", "data\n" + l2 + "\n", nil, ""},
		{"sensitive-file-name", "aadhaar photo", "\x00\x01", []string{"sensitive-file-name"}, "Aadhaar card front.jpg"},
		{"sensitive-file-name", "passport scan PDF", "%PDF-1.7\n", []string{"sensitive-file-name"}, "my_passport_2024.pdf"},
		{"sensitive-file-name", "plain photo", "\x00\x01", nil, "holiday.jpg"},
		{"sensitive-file-name", "text file named passport", "notes\n", nil, "passport-notes.txt"},
	}
}

func TestRules(t *testing.T) {
	f := newFakeSecrets(1)
	cases := ruleCases(f)
	pos, neg := map[string]bool{}, map[string]bool{}
	for i, c := range cases {
		if len(c.want) > 0 {
			pos[c.rule] = true
		} else {
			neg[c.rule] = true
		}
		t.Run(c.rule+"/"+c.name, func(t *testing.T) {
			dir := t.TempDir()
			name := c.file
			if name == "" {
				name = "f" + string(rune('a'+i%26)) + ".txt"
			}
			writeFile(t, filepath.Join(dir, name), c.content)
			got := ruleIDs(scanDir(t, Options{}, dir))
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
	for _, id := range wantRuleIDs {
		if !pos[id] || !neg[id] {
			t.Errorf("rule %s needs a positive and a negative case (pos=%v neg=%v)", id, pos[id], neg[id])
		}
	}
}

func TestPEMLineAndBlockWithoutEnd(t *testing.T) {
	f := newFakeSecrets(2)
	dir := t.TempDir()
	// Truncated block (no END) is still reported, at the BEGIN line, and the text after it is scanned.
	content := "line one\n\n" + pemBegin("EC") + "\n" + strings.Join(f.pemBody, "\n") + "\nthen ordinary text: GITHUB_TOKEN=" + f.githubClassic + "\n"
	writeFile(t, filepath.Join(dir, "k.pem"), content)
	got := scanDir(t, Options{}, dir)
	if len(got) != 2 || got[0].RuleID != "private-key" || got[0].Line != 3 || got[1].RuleID != "github-token" || got[1].Line != 16 {
		t.Fatalf("got %+v", got)
	}
}

func TestSameKeyInPEMAndGCPHasSameBody(t *testing.T) {
	// Fingerprints differ between rules (the rule id is in the HMAC) but the normalised
	// body is the same, so a pem file and the JSON string of the same key agree per rule.
	f := newFakeSecrets(3)
	a := normalizePEM([]byte(f.pemFile("")))
	b := normalizePEM([]byte(pemBegin("") + `\n` + strings.Join(f.pemBody, `\n`) + `\n` + pemEndLine("") + `\n`))
	if string(a) != string(b) || string(a) != strings.Join(f.pemBody, "") {
		t.Fatal("normalised PEM bodies differ")
	}
}
