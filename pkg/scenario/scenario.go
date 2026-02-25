// Package scenario provides security test scenario management.
package scenario

import (
	"fmt"
	"time"
)

// TestScenario represents a security test scenario.
type TestScenario struct {
	ID              string
	Name            string
	Description     string
	Type            string
	Severity        string
	OWASPTop10      string
	ThreatModel     string
	AttackVector    string
	AttackComplexity string
	PrivilegesRequired string
	UserInteraction  string
	Scope           string
	Confidentiality string
	Integrity       string
	Availability    string
	Payloads        []string
	Mitigation      string
	References      []string
	LastUpdated     time.Time
	Active          bool
}

// ScenarioRunner runs security test scenarios.
type ScenarioRunner struct {
	scenarios []TestScenario
	results   []ScenarioResult
}

// ScenarioResult represents a test scenario result.
type ScenarioResult struct {
	ScenarioID    string
	ScenarioName  string
	Passed        bool
	Timestamp     time.Time
	Duration      int64
	Payload       string
	ActualResult  string
	ExpectedResult string
}

// NewScenarioRunner creates a new scenario runner.
func NewScenarioRunner() *ScenarioRunner {
	return &ScenarioRunner{
		scenarios: make([]TestScenario, 0),
		results:   make([]ScenarioResult, 0),
	}
}

// AddScenario adds a test scenario.
func (r *ScenarioRunner) AddScenario(scenario TestScenario) {
	scenario.LastUpdated = time.Now()
	r.scenarios = append(r.scenarios, scenario)
}

// GetScenarios returns all scenarios.
func (r *ScenarioRunner) GetScenarios() []TestScenario {
	return r.scenarios
}

// GetScenariosByType returns scenarios by type.
func (r *ScenarioRunner) GetScenariosByType(scenarioType string) []TestScenario {
	var result []TestScenario
	for _, scenario := range r.scenarios {
		if scenario.Type == scenarioType {
			result = append(result, scenario)
		}
	}
	return result
}

// GetActiveScenarios returns active scenarios.
func (r *ScenarioRunner) GetActiveScenarios() []TestScenario {
	var result []TestScenario
	for _, scenario := range r.scenarios {
		if scenario.Active {
			result = append(result, scenario)
		}
	}
	return result
}

// RunScenario runs a single test scenario.
func (r *ScenarioRunner) RunScenario(scenarioID string) *ScenarioResult {
	scenario := r.getScenarioByID(scenarioID)
	if scenario == nil {
		return nil
	}

	startTime := time.Now()

	// In production: execute the scenario against target
	// For demo: simulate test execution
	result := &ScenarioResult{
		ScenarioID:   scenario.ID,
		ScenarioName: scenario.Name,
		Passed:       true,
		Timestamp:    startTime,
		Duration:     0,
		Payload:      scenario.Payloads[0],
		ActualResult: "Test executed successfully",
		ExpectedResult: "Security control validated",
	}

	r.results = append(r.results, *result)
	return result
}

// RunAllScenarios runs all active scenarios.
func (r *ScenarioRunner) RunAllScenarios() []ScenarioResult {
	var results []ScenarioResult

	for _, scenario := range r.GetActiveScenarios() {
		result := r.RunScenario(scenario.ID)
		if result != nil {
			results = append(results, *result)
		}
	}

	return results
}

// getScenarioByID retrieves a scenario by ID.
func (r *ScenarioRunner) getScenarioByID(id string) *TestScenario {
	for i := range r.scenarios {
		if r.scenarios[i].ID == id {
			return &r.scenarios[i]
		}
	}
	return nil
}

// GetResults returns all test results.
func (r *ScenarioRunner) GetResults() []ScenarioResult {
	return r.results
}

// GenerateReport generates scenario report.
func (r *ScenarioRunner) GenerateReport() string {
	var report string

	report += "=== Security Test Scenario Report ===\n\n"

	// Summary
	totalScenarios := len(r.GetScenarios())
	activeScenarios := len(r.GetActiveScenarios())
	totalResults := len(r.results)

	report += "Total Scenarios: " + fmt.Sprintf("%d", totalScenarios) + "\n"
	report += "Active Scenarios: " + fmt.Sprintf("%d", activeScenarios) + "\n"
	report += "Tests Executed: " + fmt.Sprintf("%d", totalResults) + "\n\n"

	// Scenario details
	if totalScenarios > 0 {
		report += "Test Scenarios:\n"
		for i, scenario := range r.GetScenarios() {
			status := "✓"
			if !scenario.Active {
				status = "✗"
			}
			report += "  [" + fmt.Sprintf("%d", i+1) + "] " + status + " " + scenario.Name + "\n"
			report += "      Type: " + scenario.Type + "\n"
			report += "      Severity: " + scenario.Severity + "\n"
			report += "      OWASP: " + scenario.OWASPTop10 + "\n"
			report += "      Payloads: " + fmt.Sprintf("%d", len(scenario.Payloads)) + "\n\n"
		}
	}

	// Results
	if totalResults > 0 {
		report += "Test Results:\n"
		for i, result := range r.results {
			status := "PASS"
			if !result.Passed {
				status = "FAIL"
			}
			report += "  [" + fmt.Sprintf("%d", i+1) + "] " + status + " - " + result.ScenarioName + "\n"
			report += "      Duration: " + fmt.Sprintf("%dms", result.Duration) + "ms\n"
			report += "      Payload: " + result.Payload + "\n\n"
		}
	}

	return report
}

// CreateCommonScenarios creates common security test scenarios.
func CreateCommonScenarios() []TestScenario {
	scenarios := []TestScenario{
		{
			ID:              "sc-001",
			Name:            "SQL Injection Authentication Bypass",
			Description:     "Test SQL injection vulnerability in login form",
			Type:            "sql_injection",
			Severity:        "CRITICAL",
			OWASPTop10:      "A03:2021-Injection",
			ThreatModel:     "Authentication System",
			AttackVector:    "Network",
			AttackComplexity: "Low",
			PrivilegesRequired: "None",
			UserInteraction: "None",
			Scope:           "Changed",
			Confidentiality: "High",
			Integrity:       "High",
			Availability:    "High",
			Payloads: []string{
				"' OR '1'='1",
				"' OR 1=1--",
				"admin'--",
			},
			Mitigation: "Use parameterized queries, input validation",
			References: []string{
				"https://owasp.org/www-community/attacks/SQL_Injection",
			},
			Active: true,
		},
		{
			ID:              "sc-002",
			Name:            "Cross-Site Scripting Reflected",
			Description:     "Test XSS vulnerability in search parameter",
			Type:            "xss",
			Severity:        "HIGH",
			OWASPTop10:      "A03:2021-Injection",
			ThreatModel:     "Web Application",
			AttackVector:    "Network",
			AttackComplexity: "Low",
			PrivilegesRequired: "None",
			UserInteraction: "Low",
			Scope:           "Unchanged",
			Confidentiality: "Low",
			Integrity:       "Low",
			Availability:    "None",
			Payloads: []string{
				"<script>alert('XSS')</script>",
				"<img src=x onerror=alert('XSS')>",
			},
			Mitigation: "Output encoding, CSP headers, input validation",
			References: []string{
				"https://owasp.org/www-community/attacks/xss/",
			},
			Active: true,
		},
		{
			ID:              "sc-003",
			Name:            "Command Injection",
			Description:     "Test command injection in ping utility",
			Type:            "command_injection",
			Severity:        "CRITICAL",
			OWASPTop10:      "A03:2021-Injection",
			ThreatModel:     "Network Service",
			AttackVector:    "Network",
			AttackComplexity: "Low",
			PrivilegesRequired: "Low",
			UserInteraction: "None",
			Scope:           "Unchanged",
			Confidentiality: "High",
			Integrity:       "High",
			Availability:    "High",
			Payloads: []string{
				"; ls -la",
				"| cat /etc/passwd",
				"&& whoami",
			},
			Mitigation: "Input validation, whitelist, avoid shell execution",
			References: []string{
				"https://owasp.org/www-community/attacks/Command_Injection",
			},
			Active: true,
		},
		{
			ID:              "sc-004",
			Name:            "Path Traversal",
			Description:     "Test path traversal in file download",
			Type:            "path_traversal",
			Severity:        "HIGH",
			OWASPTop10:      "A05:2021-Security Misconfiguration",
			ThreatModel:     "File System",
			AttackVector:    "Network",
			AttackComplexity: "Low",
			PrivilegesRequired: "None",
			UserInteraction: "None",
			Scope:           "Unchanged",
			Confidentiality: "High",
			Integrity:       "None",
			Availability:    "None",
			Payloads: []string{
				"../../../etc/passwd",
				"%2e%2e%2f%2e%2e%2f",
			},
			Mitigation: "Input validation, whitelist, chroot",
			References: []string{
				"https://owasp.org/www-community/attacks/Path_Traversal",
			},
			Active: true,
		},
		{
			ID:              "sc-005",
			Name:            "SSRF to Cloud Metadata",
			Description:     "Test SSRF vulnerability exposing cloud metadata",
			Type:            "ssrf",
			Severity:        "CRITICAL",
			OWASPTop10:      "A10:2021-Server-Side Request Forgery",
			ThreatModel:     "Cloud Infrastructure",
			AttackVector:    "Network",
			AttackComplexity: "Low",
			PrivilegesRequired: "None",
			UserInteraction: "None",
			Scope:           "Changed",
			Confidentiality: "High",
			Integrity:       "High",
			Availability:    "High",
			Payloads: []string{
				"http://169.254.169.254/latest/meta-data/",
				"http://127.0.0.1:8080",
			},
			Mitigation: "URL validation, network segmentation, firewall rules",
			References: []string{
				"https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
			},
			Active: true,
		},
	}

	return scenarios
}

// GetCommonScenarios returns common test scenarios.
func GetCommonScenarios() []TestScenario {
	return CreateCommonScenarios()
}

// GetScenario returns scenario.
func GetScenario(runner *ScenarioRunner, id string) *TestScenario {
	return runner.getScenarioByID(id)
}

// GetScenarioResult returns scenario result.
func GetScenarioResult(result *ScenarioResult) *ScenarioResult {
	return result
}