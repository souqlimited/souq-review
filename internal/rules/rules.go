// Package rules holds the deterministic pre-scan: secret, Nigerian PII,
// infrastructure, workflow and code checks with control mappings. The same
// patterns redact prompts and reports before anything leaves the runner.
package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/souqlimited/souq-review/internal/model"
)

// Rule describes one deterministic check.
type Rule struct {
	ID                 string
	Title              string
	Category           string
	Severity           string
	Confidence         string
	Description        string
	Why                string
	Remediation        string
	Plain              string
	Pattern            string
	Keywords           []string
	Multiline          bool
	Redact             bool
	RedactOnly         bool
	IgnorePlaceholders bool
}

type compiledRule struct {
	Rule
	re *regexp.Regexp
}

// Catalog is a compiled, immutable rule set.
type Catalog struct {
	rules []compiledRule
	byID  map[string]int
}

var categoryControls = map[string][]string{
	"Secrets": {
		"CBN CSF 4.3 (Access control)",
		"NDPA 2023 s.24 (Security measures)",
		"ISO/IEC 27001:2022 A.8.24 (Use of cryptography)",
		"PCI DSS 4.0 Req 3.5 (Protect stored account data)",
		"NIST CSF 2.0 PR.AA (Identity management and access control)",
	},
	"PII": {
		"NDPA 2023 s.24 (Security measures)",
		"NDPA 2023 s.25 (Data subject rights)",
		"NDPC GAID 2025 (General application and implementation directive)",
		"CBN CSF (Customer data protection)",
		"ISO/IEC 27001:2022 A.5.34 (Privacy and protection of PII)",
		"PCI DSS 4.0 Req 3.4 (Sensitive authentication data)",
		"NIST CSF 2.0 PR.DS (Data security)",
	},
	"IaC": {
		"CBN CSF 4.1 (Configuration management)",
		"ISO/IEC 27001:2022 A.8.9 (Configuration management)",
		"PCI DSS 4.0 Req 2.2 (System components hardening)",
		"NIST CSF 2.0 PR.IR (Technology infrastructure resilience)",
	},
	"Workflows": {
		"CBN CSF 4.2 (Change management)",
		"ISO/IEC 27001:2022 A.8.32 (Change management)",
		"NIST CSF 2.0 PR.PS (Platform security)",
		"PCI DSS 4.0 Req 6.5 (Secure change management)",
	},
	"Code": {
		"CBN CSF 4.2 (Secure development)",
		"ISO/IEC 27001:2022 A.8.28 (Secure coding)",
		"PCI DSS 4.0 Req 6.2 (Secure software development)",
		"NIST CSF 2.0 PR.PS (Platform security)",
	},
}

// Controls returns the control references for a category.
func Controls(category string) []string {
	src := categoryControls[category]
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// Categories lists the known rule categories.
func Categories() []string {
	return []string{"Secrets", "PII", "IaC", "Workflows", "Code"}
}

var ruleDefs = []Rule{
	// Secrets
	{
		ID: "SEC-AWS-ACCESS-KEY", Title: "AWS access key committed", Category: "Secrets",
		Severity: "critical", Confidence: "high", Redact: true,
		Description: "An AWS access key ID appears in the change.",
		Why:         "Anyone with access to the repository or fork history can use the key to reach cloud resources until it is rotated.",
		Remediation: "Rotate the key, remove it from history, and load credentials from short-lived OIDC federation or a secret store.",
		Plain:       "A cloud password may be exposed in the code. Treat it as compromised and rotate it.",
		Pattern:     `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,
	},
	{
		ID: "SEC-PRIVATE-KEY", Title: "Private key block committed", Category: "Secrets",
		Severity: "critical", Confidence: "high", Redact: true, Multiline: true, RedactOnly: true,
		Description: "A PEM private key block appears in the change.",
		Why:         "A leaked private key allows impersonation of the service or signer it belongs to.",
		Remediation: "Revoke the key pair and store the replacement in a managed secret store.",
		Plain:       "A private key is in the repository and must be treated as compromised.",
		Pattern:     `(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`,
	},
	{
		ID: "SEC-PRIVATE-KEY-HEADER", Title: "Private key header committed", Category: "Secrets",
		Severity: "critical", Confidence: "high", Redact: true,
		Description: "A PEM private key header appears in the change.",
		Why:         "A leaked private key allows impersonation of the service or signer it belongs to.",
		Remediation: "Remove the key, revoke it, and load the replacement from a managed secret store.",
		Plain:       "A private key is in the repository and must be treated as compromised.",
		Pattern:     `-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`,
	},
	{
		ID: "SEC-GITHUB-TOKEN", Title: "GitHub token committed", Category: "Secrets",
		Severity: "high", Confidence: "high", Redact: true,
		Description: "A GitHub personal access or fine-grained token appears in the change.",
		Why:         "The token can read or modify repositories and packages allowed by its scopes.",
		Remediation: "Revoke the token in GitHub settings and use GITHUB_TOKEN or GitHub App credentials with short expiry.",
		Plain:       "A GitHub password token is exposed and should be revoked.",
		Pattern:     `\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`,
	},
	{
		ID: "SEC-STRIPE-KEY", Title: "Stripe live key committed", Category: "Secrets",
		Severity: "critical", Confidence: "high", Redact: true,
		Description: "A Stripe live secret or restricted key appears in the change.",
		Why:         "The key can move money, issue refunds and read customer payment data.",
		Remediation: "Roll the key in the Stripe dashboard, restrict the new key by IP and scope, and store it in a secret manager.",
		Plain:       "A live payment key is exposed and should be rolled immediately.",
		Pattern:     `\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b`,
	},
	{
		ID: "SEC-SLACK-TOKEN", Title: "Slack token committed", Category: "Secrets",
		Severity: "high", Confidence: "high", Redact: true,
		Description: "A Slack API token appears in the change.",
		Why:         "The token can read messages and post into internal channels.",
		Remediation: "Revoke the token, rotate the bot credentials and store them in a secret manager.",
		Plain:       "A Slack access token is exposed and should be revoked.",
		Pattern:     `\bxox[baprs]-[0-9A-Za-z-]{10,}\b`,
	},
	{
		ID: "SEC-GOOGLE-API-KEY", Title: "Google API key committed", Category: "Secrets",
		Severity: "high", Confidence: "high", Redact: true,
		Description: "A Google API key appears in the change.",
		Why:         "Unrestricted Google API keys can be abused for billable API calls.",
		Remediation: "Rotate the key, apply API and HTTP referrer restrictions, and keep the key in a secret store.",
		Plain:       "A Google API key is exposed and should be replaced.",
		Pattern:     `\bAIza[0-9A-Za-z_-]{35}\b`,
	},
	{
		ID: "SEC-AZURE-STORAGE-KEY", Title: "Azure storage account key committed", Category: "Secrets",
		Severity: "high", Confidence: "high", Redact: true,
		Description: "An Azure storage account key appears in the change.",
		Why:         "The key grants full control over the storage account and its data.",
		Remediation: "Rotate the storage key and switch to managed identity or short-lived SAS tokens.",
		Plain:       "A cloud storage master key is exposed and should be rotated.",
		Pattern:     `(?i)(?:AccountKey|storage[_-]?key)\s*=\s*([A-Za-z0-9+/]{40,}={0,2})`,
	},
	{
		ID: "SEC-DB-URL", Title: "Database URL with embedded password", Category: "Secrets",
		Severity: "critical", Confidence: "high", Redact: true,
		Description: "A database connection string includes a password.",
		Why:         "The credentials may allow direct access to customer or transaction data.",
		Remediation: "Rotate the database password, remove it from source, and inject it from a secret manager at runtime.",
		Plain:       "A database password is written in the code and should be changed.",
		Pattern:     `(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:([^@\s/]+)@[^\s]+`,
	},
	{
		ID: "SEC-GENERIC-PASSWORD", Title: "Hardcoded password or API key", Category: "Secrets",
		Severity: "high", Confidence: "medium", Redact: true, IgnorePlaceholders: true,
		Description: "A password, secret or API key is assigned a literal value.",
		Why:         "Hardcoded credentials spread across source, CI and backups, and are hard to rotate.",
		Remediation: "Move the value to a secret manager or environment variable supplied at runtime and rotate the exposed value.",
		Plain:       "A password is written directly in the code instead of a secure store.",
		Pattern:     `(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']([^"'\s]{8,})["']`,
	},
	{
		ID: "SEC-BEARER-TOKEN", Title: "Hardcoded bearer token", Category: "Secrets",
		Severity: "high", Confidence: "high", Redact: true,
		Description: "An Authorization header contains a literal bearer token.",
		Why:         "The token grants whatever access the calling identity has until it expires.",
		Remediation: "Remove the token, rotate it and obtain tokens at runtime from an identity provider.",
		Plain:       "An access token is written in the code and should be revoked.",
		Pattern:     `(?i)authorization\s*[:=]\s*["']?bearer\s+([A-Za-z0-9._~+/-]{16,}=*)`,
	},
	{
		ID: "SEC-JWT", Title: "Hardcoded JSON web token", Category: "Secrets",
		Severity: "medium", Confidence: "medium", Redact: true,
		Description: "A literal JSON web token appears in the change.",
		Why:         "A signed token can impersonate a user or service until it expires.",
		Remediation: "Remove the token, revoke it where possible and issue tokens at runtime.",
		Plain:       "A signed access token is present in the code.",
		Pattern:     `\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`,
	},

	// Nigerian PII
	{
		ID: "NG-BVN", Title: "Bank Verification Number in the change", Category: "PII",
		Severity: "high", Confidence: "high", Redact: true, IgnorePlaceholders: true,
		Description: "An 11 digit BVN appears next to a BVN label.",
		Why:         "BVN is sensitive identity data. A raw value in source, fixtures or logs can reach production, screenshots or third parties.",
		Remediation: "Remove the value, use synthetic test data, mask all but the last four digits, and load real values only from approved data stores.",
		Plain:       "A customer's bank identity number is written in the code or test data.",
		Pattern:     `(?i)\b(?:bvn|bank verification number|bank verification no)\b[^\d\n]{0,24}(\d{11})\b`,
	},
	{
		ID: "NG-NIN", Title: "National Identification Number in the change", Category: "PII",
		Severity: "high", Confidence: "high", Redact: true, IgnorePlaceholders: true,
		Description: "An 11 digit NIN appears next to a NIN label.",
		Why:         "NIN is government identity data with high breach impact and strict handling expectations under NDPA.",
		Remediation: "Remove the value, replace fixtures with synthetic data, mask output and restrict storage to an approved, audited system.",
		Plain:       "A national identity number is written in the code or test data.",
		Pattern:     `(?i)\b(?:nin|national identification number|national identity number)\b[^\d\n]{0,24}(\d{11})\b`,
	},
	{
		ID: "NG-TIN", Title: "Tax Identification Number in the change", Category: "PII",
		Severity: "medium", Confidence: "medium", Redact: true, IgnorePlaceholders: true,
		Description: "A TIN appears next to a tax identification label.",
		Why:         "Tax identifiers link to customer and business records and should not sit in source code.",
		Remediation: "Remove the value from the change and use synthetic placeholders in fixtures.",
		Plain:       "A tax identification number is written in the code or test data.",
		Pattern:     `(?i)\b(?:tin|tax identification number)\b[^\d\n]{0,24}(\d{8,12})\b`,
	},
	{
		ID: "NG-ACCOUNT", Title: "Nigerian bank account number in the change", Category: "PII",
		Severity: "high", Confidence: "medium", Redact: true, IgnorePlaceholders: true,
		Description: "A 10 digit NUBAN account number appears next to an account label.",
		Why:         "Account numbers are financial identifiers and a common target for fraud and social engineering.",
		Remediation: "Remove the value, mask all but the last four digits and keep account data in an approved data store with retention limits.",
		Plain:       "A customer bank account number is written in the code or test data.",
		Pattern:     `(?i)\b(?:account(?:[_\s-]*(?:number|no))?|acct(?:[_\s-]*(?:number|no))?|nuban)\b[^\d\n]{0,24}(\d{10})\b`,
	},
	{
		ID: "NG-PHONE", Title: "Nigerian phone number in the change", Category: "PII",
		Severity: "medium", Confidence: "medium", Redact: true, IgnorePlaceholders: true,
		Description: "A Nigerian mobile number appears next to a phone label.",
		Why:         "Phone numbers identify customers and feed SIM swap and phishing attacks.",
		Remediation: "Remove or mask the number, and use synthetic numbers such as 0800 000 0000 in fixtures.",
		Plain:       "A customer phone number is written in the code or test data.",
		Pattern:     `(?i)\b(?:phone(?:[_\s-]?number)?|mobile(?:[_\s-]?number)?|tel)\b[^\d\n]{0,16}((?:\+?234|0)[789][01]\d{8})\b`,
	},
	{
		ID: "NG-PHONE-INTL", Title: "Nigerian phone number in international format", Category: "PII",
		Severity: "medium", Confidence: "medium", Redact: true, IgnorePlaceholders: true,
		Description: "A Nigerian mobile number in +234 or 234 format appears in the change.",
		Why:         "Phone numbers identify customers and feed SIM swap and phishing attacks.",
		Remediation: "Remove or mask the number and use synthetic data in fixtures.",
		Plain:       "A customer phone number is written in the code or test data.",
		Pattern:     `(?:\+234|\b234)[789][01]\d{8}\b`,
	},
	{
		ID: "NG-PII-LOGGED", Title: "Personal data written to logs", Category: "PII",
		Severity: "high", Confidence: "medium",
		Description: "A log statement references BVN, NIN, account, phone or another personal data field without masking.",
		Why:         "Logs are copied into monitoring and support tools with wider access than the database, turning a PR into a data breach.",
		Remediation: "Remove the field from the log or pass it through a masking helper. Never log raw BVN, NIN, account numbers or phone numbers.",
		Plain:       "The change may write customer data to log files.",
		Pattern:     `(?i)\b(?:console\.(?:log|info|warn|error|debug)|(?:log|logger)\.(?:trace|debug|info|warn|error|fatal)|fmt\.Print\w*|println|print|puts)\s*\([^)\n]*(?:\bbvn\b|\bnin\b|account[_\s-]?(?:number|no)|phone|mobile)[^)\n]*\)`,
	},
	{
		ID: "NG-PII-ERROR-DETAIL", Title: "Personal data in an error message", Category: "PII",
		Severity: "medium", Confidence: "medium",
		Description: "An error or exception message includes a personal data field.",
		Why:         "Exception trackers, API error responses and screenshots can leak identifiers to staff and third parties.",
		Remediation: "Use a generic error with a correlation ID and keep personal data out of the message.",
		Plain:       "An error message may show customer data to users or crash tools.",
		Pattern:     `(?i)\b(?:throw\s+new\s+[\w.]*(?:error|exception)|new\s+[\w.]*(?:error|exception)|fmt\.errorf|errors\.new|panic|raise|error\s*\()\s*\(?[^\n]*(?:\bbvn\b|\bnin\b|account[_\s-]?(?:number|no)|phone|mobile)[^\n]*`,
	},
	{
		ID: "NG-PII-UNMASKED-RESPONSE", Title: "Unmasked personal data in an API response", Category: "PII",
		Severity: "medium", Confidence: "medium",
		Description: "An API response sends a BVN, NIN, account number or phone number field without masking.",
		Why:         "Full identifiers in API responses reach browser caches, analytics, screenshots and third-party scripts.",
		Remediation: "Return a masked value, or return the full value only from an authorised audited endpoint with a documented purpose.",
		Plain:       "The change may send full customer identity data back to a client.",
		Pattern:     `(?i)\b(?:res|response|reply|ctx)\.(?:json|send|write|end|status\s*\([^)]*\)\s*\.\s*json)\s*\([^)\n]*(?:\bbvn\b|\bnin\b|account[_\s-]?(?:number|no)|phone|mobile)[^)\n]*\)`,
	},
	{
		ID: "NG-PII-COLLECTION", Title: "BVN or NIN collection point", Category: "PII",
		Severity: "medium", Confidence: "medium",
		Description: "A form, input or request field collects BVN or NIN.",
		Why:         "NDPA expects a lawful basis, clear consent language, a privacy notice and a documented retention period for sensitive identifiers.",
		Remediation: "Confirm the consent control, privacy notice link, access restriction, audit logging and retention period around this field.",
		Plain:       "The change collects a sensitive identity number, so consent and privacy wording need checking.",
		Pattern:     `(?i)(?:<(?:input|select|textarea)\b[^>]*\b(?:bvn|nin)\b[^>]*>|\b(?:name|id|formcontrolname|v-model)\s*[:=]\s*["'][^"']*(?:\bbvn\b|\bnin\b)[^"']*["'])`,
	},
	{
		ID: "NG-PII-STORAGE", Title: "Stored BVN or NIN field", Category: "PII",
		Severity: "low", Confidence: "low",
		Description: "A schema, model or migration defines a BVN or NIN field.",
		Why:         "Stored identity data needs access control, encryption, audit access and a retention limit.",
		Remediation: "Confirm encryption at rest, least-privilege access, access auditing and a retention, expiry or purge setting.",
		Plain:       "The change stores a sensitive identity number in the database.",
		Pattern:     `(?i)(?:(?:^|[\s{,(])(?:bvn|nin)\s*[?:]?\s*(?:string|number|int|bigint|text|varchar|char|uuid|str|boolean|date)\b|\b(?:bvn|nin)\s+(?:varchar|char|text|bigint|numeric)\b)`,
	},

	// Infrastructure as code
	{
		ID: "IAC-TF-PUBLIC-STORAGE", Title: "Publicly readable storage bucket", Category: "IaC",
		Severity: "high", Confidence: "high",
		Description: "A Terraform storage bucket sets a public ACL.",
		Why:         "Public buckets expose uploaded documents, backups and customer data to the internet.",
		Remediation: "Set acl = \"private\", enable public access blocking and serve files through signed URLs.",
		Plain:       "Cloud storage is configured so anyone on the internet can read it.",
		Pattern:     `(?i)\b(?:acl|access[_\s-]?control)\s*=\s*["'](?:public-read(?:-write)?|public)["']`,
	},
	{
		ID: "IAC-TF-PUBLIC-DB", Title: "Publicly accessible database", Category: "IaC",
		Severity: "high", Confidence: "high",
		Description: "A Terraform database sets publicly_accessible = true.",
		Why:         "A database reachable from the internet widens the attack surface and is a common breach route.",
		Remediation: "Set publicly_accessible = false and place the database in private subnets with security groups.",
		Plain:       "A database is open to connections from the internet.",
		Pattern:     `(?i)\bpublicly_accessible\s*=\s*true\b`,
	},
	{
		ID: "IAC-TF-ENCRYPTION-OFF", Title: "Encryption disabled at rest", Category: "IaC",
		Severity: "medium", Confidence: "medium",
		Description: "A Terraform resource disables encryption at rest.",
		Why:         "Unencrypted storage exposes data if a disk, snapshot or bucket copy leaks.",
		Remediation: "Enable storage encryption with a customer-managed key where required.",
		Plain:       "Stored data is not encrypted, which weakens protection if a copy leaks.",
		Pattern:     `(?i)\b(?:storage_encrypted|encrypted|encrypt)\s*=\s*false\b`,
	},
	{
		ID: "IAC-TF-OPEN-INGRESS", Title: "Ingress open to the internet", Category: "IaC",
		Severity: "medium", Confidence: "medium",
		Description: "A Terraform security group allows ingress from 0.0.0.0/0.",
		Why:         "World-open ingress exposes services to scanning and brute force.",
		Remediation: "Restrict cidr_blocks to known networks, or place an authenticated gateway in front.",
		Plain:       "A network rule lets anyone on the internet connect to a service.",
		Pattern:     `(?i)\bcidr_blocks?\s*=\s*\[?[^\]]*["']0\.0\.0\.0/0["']`,
	},
	{
		ID: "IAC-K8S-PRIVILEGED", Title: "Privileged Kubernetes container", Category: "IaC",
		Severity: "high", Confidence: "high",
		Description: "A Kubernetes manifest sets privileged: true.",
		Why:         "A privileged container can escape to the host and take over the cluster.",
		Remediation: "Remove privileged or set it to false, then grant only the specific capabilities required.",
		Plain:       "A container runs with full host-level power it probably does not need.",
		Pattern:     `(?i)\bprivileged\s*:\s*true\b`,
	},
	{
		ID: "IAC-K8S-HOST-NAMESPACE", Title: "Kubernetes host namespace enabled", Category: "IaC",
		Severity: "medium", Confidence: "medium",
		Description: "A Kubernetes pod uses the host network, PID or IPC namespace.",
		Why:         "Sharing host namespaces breaks isolation and can expose host services or processes.",
		Remediation: "Set hostNetwork, hostPID and hostIPC to false unless the workload is a node-level agent.",
		Plain:       "A container shares the host's network or process space.",
		Pattern:     `(?i)\bhost(?:Network|PID|IPC)\s*:\s*true\b`,
	},
	{
		ID: "IAC-COMPOSE-PRIVILEGED", Title: "Privileged Docker Compose service", Category: "IaC",
		Severity: "high", Confidence: "high",
		Description: "A Docker Compose service sets privileged: true.",
		Why:         "A privileged container can access host devices and escape isolation.",
		Remediation: "Remove privileged and add only the capabilities the service needs.",
		Plain:       "A container runs with full control of the host.",
		Pattern:     `(?i)\bprivileged\s*:\s*true\b`,
	},
	{
		ID: "IAC-COMPOSE-DOCKER-SOCKET", Title: "Docker socket mounted into container", Category: "IaC",
		Severity: "high", Confidence: "medium",
		Description: "A container mounts /var/run/docker.sock.",
		Why:         "Access to the Docker socket is equivalent to root on the host.",
		Remediation: "Remove the socket mount, or replace it with a restricted API proxy for the one action the service needs.",
		Plain:       "A container can control the host's Docker engine.",
		Pattern:     `/var/run/docker\.sock`,
	},
	{
		ID: "IAC-COMPOSE-HOST-NETWORK", Title: "Docker Compose service uses host networking", Category: "IaC",
		Severity: "medium", Confidence: "medium",
		Description: "A Docker Compose service sets network_mode: host.",
		Why:         "Host networking exposes every bound port on the host and bypasses network policies.",
		Remediation: "Use a bridge network and publish only the ports required.",
		Plain:       "A container shares the host network and exposes its ports directly.",
		Pattern:     `(?i)\bnetwork_mode\s*:\s*["']?host["']?`,
	},
	{
		ID: "IAC-CFN-PUBLIC", Title: "Public CloudFormation resource", Category: "IaC",
		Severity: "high", Confidence: "high",
		Description: "A CloudFormation template makes a resource publicly accessible or publicly readable.",
		Why:         "Public storage or database resources expose data to the internet.",
		Remediation: "Set PubliclyAccessible to false and use a private bucket access control with public access blocks.",
		Plain:       "Cloud infrastructure is configured for public internet access.",
		Pattern:     `(?i)\bPubliclyAccessible\s*:\s*true\b|\bAccessControl\s*:\s*PublicRead\b`,
	},

	// GitHub workflows
	{
		ID: "GH-WF-PULL-REQUEST-TARGET", Title: "pull_request_target workflow trigger", Category: "Workflows",
		Severity: "high", Confidence: "medium",
		Description: "A workflow runs on pull_request_target, which gives a write token and repository secrets to pull request events.",
		Why:         "If the workflow checks out or runs pull request code, an attacker can take over the pipeline and release process.",
		Remediation: "Use pull_request for untrusted code, avoid secrets in that workflow and require approval for fork runs.",
		Plain:       "A pipeline runs with extra trust when an outside contributor opens a pull request.",
		Pattern:     `(?mi)^\s*pull_request_target\s*:`,
	},
	{
		ID: "GH-WF-UNPINNED-ACTION", Title: "Third-party Action not pinned to a commit", Category: "Workflows",
		Severity: "medium", Confidence: "medium",
		Description: "A workflow uses an Action by tag or branch instead of a full commit SHA.",
		Why:         "The tag owner can move the tag and run new code in your pipeline.",
		Remediation: "Pin third-party Actions to a full commit SHA and let Dependabot update them.",
		Plain:       "A build step can change underneath you because it is not locked to one version.",
		Pattern:     `(?mi)^\s*(?:-\s*)?uses\s*:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:main|master|v?\d+(?:\.\d+)*)\s*$`,
	},
	{
		ID: "GH-WF-WRITE-ALL-PERMISSIONS", Title: "Workflow grants write-all permissions", Category: "Workflows",
		Severity: "medium", Confidence: "medium",
		Description: "A workflow sets permissions: write-all.",
		Why:         "Every step receives broad write access to the repository and packages.",
		Remediation: "Default to read-only and grant the specific scopes each job needs.",
		Plain:       "A pipeline step has permission to change almost anything in the repository.",
		Pattern:     `(?mi)^\s*permissions\s*:\s*["']?write-all["']?\s*$`,
	},
	{
		ID: "GH-WF-EXPRESSION-INJECTION", Title: "Untrusted input interpolated into a workflow", Category: "Workflows",
		Severity: "high", Confidence: "medium",
		Description: "A workflow interpolates pull request or issue text with ${{ }} into a shell context.",
		Why:         "An attacker can put shell commands in a pull request title or body and run them in CI.",
		Remediation: "Pass untrusted values through environment variables and quote them in the script.",
		Plain:       "Text written by an outsider can be run as a command by the pipeline.",
		Pattern:     `(?i)\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref)|issue\.(?:title|body)|comment\.body)[^}]*\}\}`,
	},
	{
		ID: "GH-WF-SECRETS-INHERIT", Title: "Reusable workflow inherits all secrets", Category: "Workflows",
		Severity: "medium", Confidence: "medium",
		Description: "A workflow call uses secrets: inherit.",
		Why:         "Every secret in the caller becomes available to the called workflow, including unrelated production keys.",
		Remediation: "Pass only the named secrets the called workflow needs and limit them to a protected environment.",
		Plain:       "A reusable pipeline receives every repository secret, not just the ones it needs.",
		Pattern:     `(?i)\bsecrets\s*:\s*inherit\b`,
	},
	{
		ID: "GH-WF-LONG-LIVED-CLOUD-KEY", Title: "Long-lived cloud credential in workflow", Category: "Workflows",
		Severity: "high", Confidence: "medium",
		Description: "A workflow references a static cloud access key or client secret.",
		Why:         "Static cloud keys do not expire and can be exfiltrated from logs or runners.",
		Remediation: "Use OIDC federation with short-lived credentials and remove the static key.",
		Plain:       "A long-lived cloud password is used by the pipeline instead of short-lived identity.",
		Pattern:     `(?i)\b(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AZURE_CLIENT_SECRET|GOOGLE_APPLICATION_CREDENTIALS|DIGITALOCEAN_ACCESS_TOKEN)\b`,
	},

	// Application code
	{
		ID: "CODE-TLS-DISABLED", Title: "TLS certificate verification disabled", Category: "Code",
		Severity: "high", Confidence: "high",
		Description: "Code disables TLS certificate verification.",
		Why:         "Traffic can be intercepted and modified without detection.",
		Remediation: "Enable certificate verification and configure the correct CA bundle instead.",
		Plain:       "A secure connection is configured to skip the identity check.",
		Pattern:     `(?i)\b(?:InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0))\b`,
	},
	{
		ID: "CODE-COMMAND-EXEC", Title: "User input passed to a shell command", Category: "Code",
		Severity: "high", Confidence: "medium",
		Description: "A shell or process execution call receives request, user or body data directly.",
		Why:         "An attacker can inject operating system commands and run them with the service account.",
		Remediation: "Use an argument list, validate against an allowlist and avoid the shell entirely.",
		Plain:       "The change may let outside input run system commands.",
		Pattern:     `(?i)\b(?:os\.system|subprocess\.(?:run|Popen|call)|exec\.Command|child_process\.exec)\s*\([^\n]*(?:req\.|request\.|input\b|user\b|params\b|body\b|query\b)`,
	},
	{
		ID: "CODE-EVAL-USER-INPUT", Title: "Untrusted input passed to eval", Category: "Code",
		Severity: "high", Confidence: "medium",
		Description: "eval or exec receives request, user or body data.",
		Why:         "Dynamic execution lets an attacker run arbitrary code inside the service.",
		Remediation: "Remove dynamic execution and use a parser or allowlisted dispatch table.",
		Plain:       "The change may run text from a user as code.",
		Pattern:     `(?i)\b(?:eval|exec)\s*\(\s*(?:req\.|request\.|input\b|user\b|params\b|body\b|query\b)`,
	},
	{
		ID: "CODE-SQL-CONCAT", Title: "SQL query built with string concatenation", Category: "Code",
		Severity: "high", Confidence: "medium",
		Description: "A SQL statement is built with concatenation, format or interpolation instead of parameters.",
		Why:         "Untrusted input can change the query and read or modify other rows.",
		Remediation: "Use parameterised queries or an ORM with bound parameters.",
		Plain:       "A database query is assembled with text, which may let input change the query.",
		Pattern:     `(?i)(?:execute|query|raw)\s*\(\s*["'` + "`" + `][^"'` + "`" + `]*(?:SELECT|INSERT|UPDATE|DELETE)[^"'` + "`" + `]*["'` + "`" + `]\s*(?:\+|%|\.format|\$\{)`,
	},
	{
		ID: "CODE-CORS-WILDCARD", Title: "CORS allows any origin", Category: "Code",
		Severity: "medium", Confidence: "medium",
		Description: "CORS is configured with a wildcard origin.",
		Why:         "Any website can call the API from a customer browser and read responses allowed by the browser.",
		Remediation: "Allowlist the exact frontend origins and avoid wildcard with credentials.",
		Plain:       "Any website is allowed to call this service from a user's browser.",
		Pattern:     `(?i)(?:Access-Control-Allow-Origin\s*[:=]\s*["']\*["']|cors\(\s*\{\s*origin\s*:\s*["']\*["'])`,
	},
	{
		ID: "CODE-DANGEROUS-HTML", Title: "Unsanitised HTML rendering", Category: "Code",
		Severity: "medium", Confidence: "medium",
		Description: "Code uses dangerouslySetInnerHTML, innerHTML or document.write.",
		Why:         "HTML built from untrusted data can run scripts in the customer's browser.",
		Remediation: "Render text through the framework's escaping and sanitise any required HTML with a vetted library.",
		Plain:       "The change may insert raw HTML into a page, which can lead to script injection.",
		Pattern:     `(?i)\b(?:dangerouslySetInnerHTML|innerHTML\s*=|document\.write\s*\()`,
	},
	{
		ID: "CODE-WEAK-HASH", Title: "Weak hash function", Category: "Code",
		Severity: "medium", Confidence: "low",
		Description: "Code uses MD5 or SHA-1.",
		Why:         "MD5 and SHA-1 are fast and collision-prone, so they are unsuitable for passwords, signatures or integrity.",
		Remediation: "Use bcrypt, scrypt or Argon2 for passwords, and SHA-256 or better for integrity.",
		Plain:       "An outdated hash is used and may not protect passwords or signatures.",
		Pattern:     `(?i)\b(?:md5|sha1)\s*\(`,
	},
}

// New compiles the built-in rule set.
func New() (*Catalog, error) {
	c := &Catalog{byID: map[string]int{}}
	for _, def := range ruleDefs {
		re, err := regexp.Compile(def.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile rule %s: %w", def.ID, err)
		}
		if _, dup := c.byID[def.ID]; dup {
			return nil, fmt.Errorf("duplicate rule id %s", def.ID)
		}
		c.byID[def.ID] = len(c.rules)
		c.rules = append(c.rules, compiledRule{Rule: def, re: re})
	}
	return c, nil
}

// Rules returns rule metadata in declaration order.
func (c *Catalog) Rules() []Rule {
	out := make([]Rule, 0, len(c.rules))
	for _, r := range c.rules {
		out = append(out, r.Rule)
	}
	return out
}

// Lookup returns a rule by ID.
func (c *Catalog) Lookup(id string) (Rule, bool) {
	idx, ok := c.byID[id]
	if !ok {
		return Rule{}, false
	}
	return c.rules[idx].Rule, true
}

// ScanLine runs deterministic checks against one added line.
func (c *Catalog) ScanLine(rel, line string, lineNo int) []model.Finding {
	out := []model.Finding{}
	for _, r := range c.rules {
		if r.Multiline || r.RedactOnly {
			continue
		}
		if !keywordsMatch(r.Keywords, line) {
			continue
		}
		m := r.re.FindStringSubmatchIndex(line)
		if m == nil {
			continue
		}
		start, end := sensitiveSpan(m)
		if start < 0 || end > len(line) || start >= end {
			continue
		}
		value := line[start:end]
		if r.IgnorePlaceholders && looksPlaceholder(value) {
			continue
		}
		masked := maskSpan(line, start, end, r.Category == "PII")
		if sanitized, _ := c.redactLineExcept(masked, r.ID); sanitized != "" {
			masked = sanitized
		}
		snippet := truncate(strings.TrimSpace(masked), 200)
		out = append(out, model.Finding{
			ID:             r.ID,
			Source:         model.SourceDeterministic,
			Title:          r.Title,
			Category:       r.Category,
			Severity:       r.Severity,
			Confidence:     r.Confidence,
			File:           rel,
			Line:           lineNo,
			Evidence:       snippet,
			Explanation:    r.Description,
			WhyItMatters:   r.Why,
			Recommendation: r.Remediation,
			PlainEnglish:   r.Plain,
			Controls:       Controls(r.Category),
			Fingerprint:    Hash(r.ID + "|" + rel + "|" + snippet),
		})
	}
	return out
}

// RedactText masks every secret and PII match in a block of text and returns
// the number of redactions.
func (c *Catalog) RedactText(text string) (string, int) {
	total := 0
	for _, r := range c.rules {
		if !r.Redact || !r.Multiline {
			continue
		}
		out, n := redactRule(r, text)
		text = out
		total += n
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if out, n := c.RedactLine(line); n > 0 {
			lines[i] = out
			total += n
		}
	}
	return strings.Join(lines, "\n"), total
}

// RedactLine masks every secret and PII match on one line.
func (c *Catalog) RedactLine(line string) (string, int) {
	return c.redactLineExcept(line, "")
}

func (c *Catalog) redactLineExcept(line, skipID string) (string, int) {
	total := 0
	for _, r := range c.rules {
		if !r.Redact || r.Multiline || r.ID == skipID {
			continue
		}
		if !keywordsMatch(r.Keywords, line) {
			continue
		}
		out, n := redactRule(r, line)
		if n > 0 {
			line = out
			total += n
		}
	}
	return line, total
}

func redactRule(r compiledRule, text string) (string, int) {
	matches := r.re.FindAllStringSubmatchIndex(text, -1)
	if len(matches) == 0 {
		return text, 0
	}
	var b strings.Builder
	last := 0
	n := 0
	for _, m := range matches {
		start, end := sensitiveSpan(m)
		if start < last || end > len(text) || start >= end {
			continue
		}
		b.WriteString(text[last:start])
		b.WriteString("[REDACTED:" + r.ID + "]")
		last = end
		n++
	}
	if n == 0 {
		return text, 0
	}
	b.WriteString(text[last:])
	return b.String(), n
}

func sensitiveSpan(m []int) (int, int) {
	if len(m) >= 4 && m[2] >= 0 && m[3] >= 0 && m[3] > m[2] {
		return m[2], m[3]
	}
	return m[0], m[1]
}

func keywordsMatch(keywords []string, line string) bool {
	if len(keywords) == 0 {
		return true
	}
	lower := strings.ToLower(line)
	for _, k := range keywords {
		if strings.Contains(lower, strings.ToLower(k)) {
			return true
		}
	}
	return false
}

func maskSpan(line string, start, end int, pii bool) string {
	mask := "[REDACTED]"
	if pii {
		val := line[start:end]
		if len(val) > 4 {
			mask = "••••" + val[len(val)-4:]
		} else {
			mask = "••••"
		}
	}
	return line[:start] + mask + line[end:]
}

func looksPlaceholder(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return true
	}
	numeric := true
	allSame := true
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			numeric = false
			break
		}
		if i > 0 && v[i] != v[0] {
			allSame = false
		}
	}
	if numeric {
		if allSame {
			return true
		}
		for _, seq := range []string{"123456789", "0123456789", "987654321"} {
			if strings.HasPrefix(v, seq) {
				return true
			}
		}
		return false
	}
	for _, marker := range []string{
		"example", "sample", "dummy", "fake", "placeholder", "changeme",
		"your_", "your-", "redacted", "xxxx", "****", "••", "test-", "test_",
		"000000", "123456",
	} {
		if strings.Contains(v, marker) {
			return true
		}
	}
	return false
}

func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// Hash returns a short stable fingerprint.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
