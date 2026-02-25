// Package generator provides security test data generation capabilities.
package generator

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// TestDataType represents a type of security test data.
type TestDataType string

const (
	TypeSQLi           TestDataType = "sql_injection"
	TypeXSS            TestDataType = "xss"
	TypeCommand        TestDataType = "command_injection"
	TypePathTraversal  TestDataType = "path_traversal"
	TypeSSRF           TestDataType = "ssrf"
	TypeRCE            TestDataType = "remote_code_execution"
	TypeCSRF           TestDataType = "csrf"
	TypeOpenRedirect   TestDataType = "open_redirect"
	TypeAuthBypass     TestDataType = "auth_bypass"
	TypePrivilegeEscalation TestDataType = "privilege_escalation"
	TypeDataExfiltration TestDataType = "data_exfiltration"
	TypeInjection      TestDataType = "injection"
)

// SecurityTestPayload represents a security test payload.
type SecurityTestPayload struct {
	Type         TestDataType
	Name         string
	Payload      string
	Description  string
	Severity     string
	Category     string
	OWASPTop10   string
	Discovery    string
}

// TestScenario represents a security test scenario.
type TestScenario struct {
	ID             string
	Name           string
	Type           TestDataType
	Payloads       []SecurityTestPayload
	ExpectedResult string
	SecurityControl string
}

// TestDataProvider provides security test data.
type TestDataProvider struct {
	data       []SecurityTestPayload
	scenarios  []TestScenario
	initialized bool
}

// NewTestDataProvider creates a new test data provider.
func NewTestDataProvider() *TestDataProvider {
	return &TestDataProvider{
		data:      make([]SecurityTestPayload, 0),
		scenarios: make([]TestScenario, 0),
	}
}

// Initialize initializes test data.
func (d *TestDataProvider) Initialize() {
	d.initSQLInjection()
	d.initXSS()
	d.initCommandInjection()
	d.initPathTraversal()
	d.initSSRF()
	// d.initRCE() // DISABLED: method not implemented
	d.initialized = true
}

// initSQLInjection initializes SQL injection payloads.
func (d *TestDataProvider) initSQLInjection() {
	payloads := []SecurityTestPayload{
		{
			Type:        TypeSQLi,
			Name:        "Basic SQLi",
			Payload:     "' OR '1'='1",
			Description: "Basic SQL injection to bypass authentication",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeSQLi,
			Name:        "Union-based SQLi",
			Payload:     "' UNION SELECT NULL,NULL,NULL--",
			Description: "Union-based SQL injection to extract data",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "SQLMap",
		},
		{
			Type:        TypeSQLi,
			Name:        "Blind SQLi",
			Payload:     "' AND SLEEP(5)--",
			Description: "Time-based blind SQL injection",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Burp Suite",
		},
		{
			Type:        TypeSQLi,
			Name:        "Error-based SQLi",
			Payload:     "' AND 1=1 UNION SELECT 1,2,3--",
			Description: "Error-based SQL injection to extract database info",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
	}

	d.data = append(d.data, payloads...)
}

// initXSS initializes XSS payloads.
func (d *TestDataProvider) initXSS() {
	payloads := []SecurityTestPayload{
		{
			Type:        TypeXSS,
			Name:        "Basic XSS",
			Payload:     "<script>alert('XSS')</script>",
			Description: "Basic reflected XSS attack",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeXSS,
			Name:        "Stored XSS",
			Payload:     "<img src=x onerror=alert('XSS')>",
			Description: "Stored XSS payload",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "OWASP ZAP",
		},
		{
			Type:        TypeXSS,
			Name:        "DOM XSS",
			Payload:     "javascript:alert('XSS')",
			Description: "DOM-based XSS attack",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeXSS,
			Name:        "XSS Bypass",
			Payload:     "<svg onload=alert('XSS')>",
			Description: "XSS bypass using SVG",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
	}

	d.data = append(d.data, payloads...)
}

// initCommandInjection initializes command injection payloads.
func (d *TestDataProvider) initCommandInjection() {
	payloads := []SecurityTestPayload{
		{
			Type:        TypeCommand,
			Name:        "Basic Command Injection",
			Payload:     "; ls -la",
			Description: "Basic command injection",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeCommand,
			Name:        "Pipe Command Injection",
			Payload:     "| cat /etc/passwd",
			Description: "Command injection using pipe",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeCommand,
			Name:        "Backtick Command Injection",
			Payload:     "`whoami`",
			Description: "Command injection using backticks",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeCommand,
			Name:        "Double Command Injection",
			Payload:     "&& id",
			Description: "Command injection using &&",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A03:2021-Injection",
			Discovery:   "Manual testing",
		},
	}

	d.data = append(d.data, payloads...)
}

// initPathTraversal initializes path traversal payloads.
func (d *TestDataProvider) initPathTraversal() {
	payloads := []SecurityTestPayload{
		{
			Type:        TypePathTraversal,
			Name:        "Basic Path Traversal",
			Payload:     "../../../etc/passwd",
			Description: "Basic path traversal attack",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A05:2021-Security Misconfiguration",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypePathTraversal,
			Name:        "URL Encoded Path Traversal",
			Payload:     "%2e%2e%2f%2e%2e%2f",
			Description: "URL encoded path traversal",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A05:2021-Security Misconfiguration",
			Discovery:   "Burp Suite",
		},
		{
			Type:        TypePathTraversal,
			Name:        "Double Encoded Path Traversal",
			Payload:     "%252e%252e%252f",
			Description: "Double encoded path traversal",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A05:2021-Security Misconfiguration",
			Discovery:   "OWASP ZAP",
		},
	}

	d.data = append(d.data, payloads...)
}

// initSSRF initializes SSRF payloads.
func (d *TestDataProvider) initSSRF() {
	payloads := []SecurityTestPayload{
		{
			Type:        TypeSSRF,
			Name:        "Basic SSRF",
			Payload:     "http://127.0.0.1:8080",
			Description: "Basic SSRF to internal services",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A10:2021-Server-Side Request Forgery",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeSSRF,
			Name:        "Cloud Metadata SSRF",
			Payload:     "http://169.254.169.254/latest/meta-data/",
			Description: "SSRF to cloud metadata service",
			Severity:    "CRITICAL",
			Category:    "Injection",
			OWASPTop10:  "A10:2021-Server-Side Request Forgery",
			Discovery:   "Manual testing",
		},
		{
			Type:        TypeSSRF,
			Name:        "File SSRF",
			Payload:     "file:///etc/passwd",
			Description: "SSRF to read local files",
			Severity:    "HIGH",
			Category:    "Injection",
			OWASPTop10:  "A05:2021-Security Misconfiguration",
			Discovery:   "Manual testing",
		},
	}

	d.data = append(d.data, payloads...)
}

// GeneratePayload generates a random security test payload.
func (d *TestDataProvider) GeneratePayload() SecurityTestPayload {
	if !d.initialized {
		d.Initialize()
	}

	payloads := d.data
	if len(payloads) == 0 {
		return SecurityTestPayload{}
	}

	idx := randInt(0, len(payloads)-1)
	return payloads[idx]
}

// GetPayloadsByType returns payloads by type.
func (d *TestDataProvider) GetPayloadsByType(typeName TestDataType) []SecurityTestPayload {
	if !d.initialized {
		d.Initialize()
	}

	var result []SecurityTestPayload
	for _, payload := range d.data {
		if payload.Type == typeName {
			result = append(result, payload)
		}
	}

	return result
}

// GenerateRandomString generates a random string.
func GenerateRandomString(length int) string {
	const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		b[i] = charset[n.Int64()]
	}
	return string(b)
}

// GenerateRandomIP generates a random IP address.
func GenerateRandomIP() string {
	return fmt.Sprintf("%d.%d.%d.%d",
		randInt(1, 254),
		randInt(0, 255),
		randInt(0, 255),
		randInt(1, 254))
}

// GenerateRandomUUID generates a random UUID.
func GenerateRandomUUID() string {
	uuid := GenerateRandomString(32)
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		uuid[:8], uuid[8:12], uuid[12:16], uuid[16:20], uuid[20:])
}

// randInt returns a random integer between min and max.
func randInt(min, max int) int {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	return int(n.Int64()) + min
}

// GenerateTestCases generates security test cases.
func GenerateTestCases(data *TestDataProvider) []TestScenario {
	if !data.initialized {
		data.Initialize()
	}

	scenarios := []TestScenario{
		{
			ID:   "tc-001",
			Name: "SQL Injection Authentication Bypass",
			Type: TypeSQLi,
			Payloads: []SecurityTestPayload{
				{Payload: "' OR '1'='1"},
				{Payload: "' OR 1=1--"},
			},
			ExpectedResult: "Authentication bypass detected",
			SecurityControl: "Input validation, parameterized queries",
		},
		{
			ID:   "tc-002",
			Name: "XSS Reflected Attack",
			Type: TypeXSS,
			Payloads: []SecurityTestPayload{
				{Payload: "<script>alert('XSS')</script>"},
				{Payload: "<img src=x onerror=alert('XSS')>"},
			},
			ExpectedResult: "XSS payload detected and sanitized",
			SecurityControl: "Output encoding, CSP headers",
		},
		{
			ID:   "tc-003",
			Name: "Command Injection",
			Type: TypeCommand,
			Payloads: []SecurityTestPayload{
				{Payload: "; ls -la"},
				{Payload: "| cat /etc/passwd"},
			},
			ExpectedResult: "Command injection attempt blocked",
			SecurityControl: "Input validation, whitelist",
		},
	}

	return scenarios
}

// MatchPayload matches payload against regex.
func MatchPayload(payload string, pattern string) bool {
	regex := regexp.MustCompile(pattern)
	return regex.MatchString(payload)
}

// EscapePayload escapes payload for safe display.
func EscapePayload(payload string) string {
	// Escape common shell metacharacters
	escaped := payload
	escaped = strings.ReplaceAll(escaped, "&", "&amp;")
	escaped = strings.ReplaceAll(escaped, "<", "&lt;")
	escaped = strings.ReplaceAll(escaped, ">", "&gt;")
	escaped = strings.ReplaceAll(escaped, "\"", "&quot;")
	escaped = strings.ReplaceAll(escaped, "'", "&#39;")
	return escaped
}

// GetPayloadCount returns total payload count.
func (d *TestDataProvider) GetPayloadCount() int {
	if !d.initialized {
		d.Initialize()
	}
	return len(d.data)
}

// GenerateReport generates test data report.
func GenerateReport(data *TestDataProvider) string {
	if !data.initialized {
		data.Initialize()
	}

	var report string

	report += "=== Security Test Data Report ===\n\n"
	report += "Total Payloads: " + fmt.Sprintf("%d", data.GetPayloadCount()) + "\n\n"

	report += "Payload Types:\n"
	typeCounts := make(map[TestDataType]int)
	for _, payload := range data.data {
		typeCounts[payload.Type]++
	}

	for typeName, count := range typeCounts {
		report += "  • " + string(typeName) + ": " + fmt.Sprintf("%d", count) + " payloads\n"
	}

	report += "\nOWASP Top 10 Coverage:\n"
	owaspTypes := make(map[string]int)
	for _, payload := range data.data {
		owaspTypes[payload.OWASPTop10]++
	}

	for owasp, count := range owaspTypes {
		report += "  • " + owasp + ": " + fmt.Sprintf("%d", count) + " payloads\n"
	}

	return report
}

// GetPayload returns payload.
func GetPayload(data *TestDataProvider, index int) SecurityTestPayload {
	if index >= 0 && index < len(data.data) {
		return data.data[index]
	}
	return SecurityTestPayload{}
}