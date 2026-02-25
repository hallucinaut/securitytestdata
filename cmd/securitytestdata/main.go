package main

import (
	"os/signal"
	"syscall"
	"context"
	"fmt"
	"os"

	"github.com/hallucinaut/securitytestdata/pkg/generator"
	"github.com/hallucinaut/securitytestdata/pkg/scenario"
)

const version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	switch os.Args[1] {
	case "generate":
		if len(os.Args) < 3 {
			fmt.Println("Error: payload type required")
			printUsage()
			return
		}
		generatePayload(os.Args[2])
	case "list":
		listPayloads()
	case "run":
		runScenarios()
	case "report":
		generateReport()
	case "info":
		if len(os.Args) < 3 {
			fmt.Println("Error: scenario ID required")
			printUsage()
			return
		}
		scenarioInfo(os.Args[2])
	case "version":
		fmt.Printf("securitytestdata version %s\n", version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Printf("Unknown command: %s\n", os.Args[1])
		printUsage()
	}
}

func printUsage() {
	fmt.Printf(`securitytestdata - Security Test Data Generator

Usage:
  securitytestdata <command> [options]

Commands:
  generate <type>  Generate security test payload
  list             List all available payloads
  run              Run test scenarios
  report           Generate test data report
  info <id>        Show scenario information
  version          Show version information
  help             Show this help message

Examples:
  securitytestdata generate sql_injection
  securitytestdata list
  securitytestdata run
`,)
}

func generatePayload(payloadType string) {
	fmt.Printf("Generating %s test payload\n", payloadType)
	fmt.Println()

	// Create provider
	provider := generator.NewTestDataProvider()
	provider.Initialize()

	// Get payloads by type
	var payloads []generator.SecurityTestPayload
	switch payloadType {
	case "sql_injection":
		payloads = provider.GetPayloadsByType(generator.TypeSQLi)
	case "xss":
		payloads = provider.GetPayloadsByType(generator.TypeXSS)
	case "command_injection":
		payloads = provider.GetPayloadsByType(generator.TypeCommand)
	case "path_traversal":
		payloads = provider.GetPayloadsByType(generator.TypePathTraversal)
	case "ssrf":
		payloads = provider.GetPayloadsByType(generator.TypeSSRF)
	case "rce":
		payloads = provider.GetPayloadsByType(generator.TypeRCE)
	default:
		// Generate random payload
		payload := provider.GeneratePayload()
		printPayload(payload)
		return
	}

	if len(payloads) == 0 {
		fmt.Println("No payloads found for type:", payloadType)
		return
	}

	fmt.Println("Available Payloads:")
	fmt.Println("==================")
	for i, payload := range payloads {
		fmt.Printf("\n[%d] %s\n", i+1, payload.Name)
		fmt.Printf("    Type: %s\n", payload.Type)
		fmt.Printf("    Payload: %s\n", payload.Payload)
		fmt.Printf("    Severity: %s\n", payload.Severity)
		fmt.Printf("    OWASP: %s\n", payload.OWASPTop10)
		fmt.Printf("    Description: %s\n", payload.Description)
	}
}

func printPayload(payload generator.SecurityTestPayload) {
	fmt.Printf("Generated Payload:\n")
	fmt.Printf("================\n\n")
	fmt.Printf("Name: %s\n", payload.Name)
	fmt.Printf("Type: %s\n", payload.Type)
	fmt.Printf("Payload: %s\n", payload.Payload)
	fmt.Printf("Severity: %s\n", payload.Severity)
	fmt.Printf("Category: %s\n", payload.Category)
	fmt.Printf("OWASP Top 10: %s\n", payload.OWASPTop10)
	fmt.Printf("Discovery Method: %s\n", payload.Discovery)
	fmt.Printf("Description: %s\n", payload.Description)
}

func listPayloads() {
	fmt.Println("Security Test Payloads")
	fmt.Println("======================")
	fmt.Println()

	provider := generator.NewTestDataProvider()
	provider.Initialize()

	fmt.Println("Payload Types Available:")
	fmt.Println("  • sql_injection - SQL injection test payloads")
	fmt.Println("  • xss - Cross-site scripting payloads")
	fmt.Println("  • command_injection - Command injection payloads")
	fmt.Println("  • path_traversal - Path traversal payloads")
	fmt.Println("  • ssrf - Server-side request forgery payloads")
	fmt.Println("  • rce - Remote code execution payloads")
	fmt.Println("  • csrf - Cross-site request forgery payloads")
	fmt.Println("  • open_redirect - Open redirect payloads")
	fmt.Println("  • auth_bypass - Authentication bypass payloads")
	fmt.Println("  • privilege_escalation - Privilege escalation payloads")
	fmt.Println()

	// Show payload counts
	fmt.Println("OWASP Top 10 Coverage:")
	fmt.Println("  • A03:2021-Injection")
	fmt.Println("  • A05:2021-Security Misconfiguration")
	fmt.Println("  • A10:2021-Server-Side Request Forgery")
	fmt.Println("  • A01:2021-Broken Access Control")
	fmt.Println("  • A07:2021-Identification and Auth Failures")
}

func runScenarios() {
	fmt.Println("Security Test Scenarios")
	fmt.Println("=======================")
	fmt.Println()

	// Create scenarios
	scenarios := scenario.CreateCommonScenarios()
	runner := scenario.NewScenarioRunner()

	// Add scenarios to runner
	for _, s := range scenarios {
		runner.AddScenario(s)
	}

	fmt.Printf("Total Scenarios: %d\n\n", len(scenarios))

	fmt.Println("Test Scenarios:")
	for i, s := range scenarios {
		fmt.Printf("[%d] %s (%s)\n", i+1, s.Name, s.Type)
		fmt.Printf("    Severity: %s | OWASP: %s\n", s.Severity, s.OWASPTop10)
		fmt.Printf("    Payloads: %d\n", len(s.Payloads))
		fmt.Println()
	}

	fmt.Println("Run with: securitytestdata run <scenario_id>")
}

func scenarioInfo(id string) {
	scenarios := scenario.CreateCommonScenarios()

	for _, s := range scenarios {
		if s.ID == id {
			fmt.Printf("Scenario Information: %s\n\n", s.Name)
			fmt.Printf("ID: %s\n", s.ID)
			fmt.Printf("Description: %s\n", s.Description)
			fmt.Printf("Type: %s\n", s.Type)
			fmt.Printf("Severity: %s\n", s.Severity)
			fmt.Printf("OWASP Top 10: %s\n", s.OWASPTop10)
			fmt.Printf("Threat Model: %s\n", s.ThreatModel)
			fmt.Printf("\nAttack Details:\n")
			fmt.Printf("  Attack Vector: %s\n", s.AttackVector)
			fmt.Printf("  Attack Complexity: %s\n", s.AttackComplexity)
			fmt.Printf("  Privileges Required: %s\n", s.PrivilegesRequired)
			fmt.Printf("  User Interaction: %s\n", s.UserInteraction)
			fmt.Printf("  Scope: %s\n", s.Scope)
			fmt.Printf("\nImpact:\n")
			fmt.Printf("  Confidentiality: %s\n", s.Confidentiality)
			fmt.Printf("  Integrity: %s\n", s.Integrity)
			fmt.Printf("  Availability: %s\n", s.Availability)
			fmt.Printf("\nPayloads:\n")
			for i, payload := range s.Payloads {
				fmt.Printf("  [%d] %s\n", i+1, payload)
			}
			fmt.Printf("\nMitigation: %s\n", s.Mitigation)
			fmt.Println("\nReferences:")
			for _, ref := range s.References {
				fmt.Printf("  • %s\n", ref)
			}
			return
		}
	}

	fmt.Println("Scenario not found:", id)
}

func generateReport() {
	fmt.Println("Generate Test Data Report")
	fmt.Println("========================")
	fmt.Println()

	provider := generator.NewTestDataProvider()
	provider.Initialize()

	fmt.Println(generator.GenerateReport(provider))
}