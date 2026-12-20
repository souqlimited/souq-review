package rules

import (
	"strings"
	"testing"

	"github.com/souqlimited/souq-review/internal/model"
)

func TestCatalogLoads(t *testing.T) {
	cat, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defs := cat.Rules()
	if len(defs) < 40 {
		t.Fatalf("expected at least 40 rules, got %d", len(defs))
	}
	seen := map[string]bool{}
	for _, r := range defs {
		if seen[r.ID] {
			t.Errorf("duplicate id %s", r.ID)
		}
		seen[r.ID] = true
		if r.Category == "" || r.Severity == "" || r.Title == "" {
			t.Errorf("incomplete rule: %+v", r)
		}
		if model.NormalizeSeverity(r.Severity) == "" {
			t.Errorf("invalid severity on %s: %s", r.ID, r.Severity)
		}
		if len(Controls(r.Category)) == 0 {
			t.Errorf("no controls for category %s", r.Category)
		}
	}
	for _, id := range []string{
		"SEC-AWS-ACCESS-KEY", "SEC-DB-URL", "SEC-GENERIC-PASSWORD",
		"NG-BVN", "NG-NIN", "NG-TIN", "NG-ACCOUNT", "NG-PHONE", "NG-PII-LOGGED",
		"IAC-TF-PUBLIC-STORAGE", "IAC-TF-PUBLIC-DB", "IAC-K8S-PRIVILEGED",
		"GH-WF-PULL-REQUEST-TARGET", "GH-WF-WRITE-ALL-PERMISSIONS",
		"CODE-TLS-DISABLED", "CODE-SQL-CONCAT",
	} {
		if _, ok := cat.Lookup(id); !ok {
			t.Errorf("missing rule %s", id)
		}
	}
}

func TestScanLineSecretsAndPII(t *testing.T) {
	cat, err := New()
	if err != nil {
		t.Fatal(err)
	}
	awsKey := "AKIAZ7Q2R4T6Y8U0W2X4"
	cases := []struct {
		name    string
		line    string
		ruleID  string
		redact  bool
		mustNot string
	}{
		{"aws key", `const key = "` + awsKey + `"`, "SEC-AWS-ACCESS-KEY", false, awsKey},
		{"bvn", `const bvn = "27150938462"`, "NG-BVN", true, "27150938462"},
		{"nin", `nin: 54901234567`, "NG-NIN", true, "54901234567"},
		{"account", `account_number = "2143658709"`, "NG-ACCOUNT", true, "2143658709"},
		{"phone", `phone: "+2348012345678"`, "NG-PHONE", true, "+2348012345678"},
		{"db url", `DATABASE_URL=postgres://app:s3cr3tpass@db.internal:5432/app`, "SEC-DB-URL", false, "s3cr3tpass"},
		{"github token", `token = "ghp_` + strings.Repeat("a1B2", 9) + `"`, "SEC-GITHUB-TOKEN", false, "ghp_"},
		{"terraform db", `  publicly_accessible = true`, "IAC-TF-PUBLIC-DB", false, ""},
		{"k8s privileged", `        privileged: true`, "IAC-K8S-PRIVILEGED", false, ""},
		{"workflow target", `  pull_request_target:`, "GH-WF-PULL-REQUEST-TARGET", false, ""},
		{"workflow write-all", `permissions: write-all`, "GH-WF-WRITE-ALL-PERMISSIONS", false, ""},
		{"tls disabled", `  InsecureSkipVerify: true,`, "CODE-TLS-DISABLED", false, ""},
		{"eval input", `eval(req.body.code)`, "CODE-EVAL-USER-INPUT", false, ""},
		{"pii logged", `console.log("bvn", customer.bvn)`, "NG-PII-LOGGED", false, ""},
	}
	for _, tc := range cases {
		findings := cat.ScanLine("src/test.ts", tc.line, 3)
		found := false
		for _, f := range findings {
			if f.ID != tc.ruleID {
				continue
			}
			found = true
			if f.Source != model.SourceDeterministic {
				t.Errorf("%s: wrong source %q", tc.name, f.Source)
			}
			if f.File != "src/test.ts" || f.Line != 3 {
				t.Errorf("%s: wrong location %s:%d", tc.name, f.File, f.Line)
			}
			if f.Fingerprint == "" || len(f.Controls) == 0 {
				t.Errorf("%s: missing fingerprint or controls", tc.name)
			}
			if tc.mustNot != "" && strings.Contains(f.Evidence, tc.mustNot) {
				t.Errorf("%s: evidence leaked %q: %s", tc.name, tc.mustNot, f.Evidence)
			}
			if tc.redact && !strings.Contains(f.Evidence, "••••") {
				t.Errorf("%s: PII evidence should be masked: %s", tc.name, f.Evidence)
			}
		}
		if !found {
			t.Errorf("%s: expected %s, got %+v", tc.name, tc.ruleID, findings)
		}
	}
}

func TestPlaceholdersIgnored(t *testing.T) {
	cat, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`const bvn = "00000000000"`,
		`const bvn = "12345678901"`,
		`const password = "example-password"`,
		`const bvn = "12345678901" // sample only`,
	} {
		for _, f := range cat.ScanLine("src/test.ts", line, 1) {
			if f.ID == "NG-BVN" || f.ID == "SEC-GENERIC-PASSWORD" {
				t.Errorf("placeholder should be ignored: %q -> %+v", line, f)
			}
		}
	}
}

func TestRedactText(t *testing.T) {
	cat, err := New()
	if err != nil {
		t.Fatal(err)
	}
	awsKey := "AKIAZ7Q2R4T6Y8U0W2X4"
	input := strings.Join([]string{
		"const key = \"" + awsKey + "\"",
		`const bvn = "27150938462"`,
		"DATABASE_URL=postgres://app:s3cr3tpass@db.internal:5432/app",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEA1234567890abcdef",
		"-----END RSA PRIVATE KEY-----",
		"const service = \"payments\";",
	}, "\n")
	out, n := cat.RedactText(input)
	if n < 4 {
		t.Fatalf("expected at least 4 redactions, got %d:\n%s", n, out)
	}
	for _, leak := range []string{awsKey, "27150938462", "s3cr3tpass", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(out, leak) {
			t.Errorf("redacted text still contains %q:\n%s", leak, out)
		}
	}
	for _, want := range []string{"[REDACTED:SEC-AWS-ACCESS-KEY]", "[REDACTED:NG-BVN]", "[REDACTED:SEC-DB-URL]", "[REDACTED:SEC-PRIVATE-KEY]", "const service"} {
		if !strings.Contains(out, want) {
			t.Errorf("redacted text missing %q:\n%s", want, out)
		}
	}
	// Redaction is idempotent.
	out2, _ := cat.RedactText(out)
	if strings.Contains(out2, "27150938462") || strings.Contains(out2, awsKey) {
		t.Errorf("second redaction leaked data:\n%s", out2)
	}
}
