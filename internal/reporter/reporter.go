package reporter

import (
	"fmt"
	"sort"
	"strings"

	"k8s-zt-validator/internal/checker"
)

// Reporter generates human-readable reports
type Reporter struct{}

// NewReporter creates a new Reporter
func NewReporter() *Reporter {
	return &Reporter{}
}

// FormatResult formats check results for console output
func (r *Reporter) FormatResult(result *checker.CheckResult) string {
	var sb strings.Builder

	// Summary
	sb.WriteString("\n")
	sb.WriteString("═══════════════════════════════════════════════════════════════\n")
	sb.WriteString("                   ZERO-TRUST VALIDATION REPORT\n")
	sb.WriteString("═══════════════════════════════════════════════════════════════\n\n")

	sb.WriteString(fmt.Sprintf("Files Scanned: %d\n", result.FilesScanned))
	sb.WriteString(fmt.Sprintf("Total Findings: %d\n\n", len(result.Findings)))

	if len(result.Findings) == 0 {
		sb.WriteString("✅ No Zero-Trust violations found!\n")
		return sb.String()
	}

	// Group by severity
	bySeverity := result.ResultAggregator()

	// Print by severity order
	severityOrder := []checker.Severity{
		checker.SeverityCritical,
		checker.SeverityHigh,
		checker.SeverityMedium,
		checker.SeverityLow,
	}

	severityIcons := map[checker.Severity]string{
		checker.SeverityCritical: "🔴",
		checker.SeverityHigh:     "🟠",
		checker.SeverityMedium:   "🟡",
		checker.SeverityLow:      "🔵",
	}

	severityCounts := make(map[checker.Severity]int)
	for _, findings := range bySeverity {
		for _, f := range findings {
			severityCounts[f.Severity]++
		}
	}

	// Print summary counts
	sb.WriteString("Summary:\n")
	for _, sev := range severityOrder {
		count := severityCounts[sev]
		if count > 0 {
			icon := severityIcons[sev]
			sb.WriteString(fmt.Sprintf("  %s %s: %d\n", icon, sev, count))
		}
	}
	sb.WriteString("\n")

	// Print detailed findings
	sb.WriteString("═══════════════════════════════════════════════════════════════\n")
	sb.WriteString("                         FINDINGS\n")
	sb.WriteString("═══════════════════════════════════════════════════════════════\n\n")

	for _, sev := range severityOrder {
		findings := bySeverity[sev]
		if len(findings) == 0 {
			continue
		}

		sb.WriteString(fmt.Sprintf("━━━ %s (%d) ━━━\n\n", sev, len(findings)))

		// Sort by resource name
		sort.Slice(findings, func(i, j int) bool {
			return findings[i].Resource < findings[j].Resource
		})

		for _, f := range findings {
			sb.WriteString(fmt.Sprintf("📛 %s\n", f.Resource))
			sb.WriteString(fmt.Sprintf("   Rule: %s\n", f.Rule))
			sb.WriteString(fmt.Sprintf("   Kind: %s\n", f.Kind))
			sb.WriteString(fmt.Sprintf("   %s\n\n", f.Message))
			sb.WriteString(fmt.Sprintf("   Fix:\n%s\n\n", indentLines(f.Fix, "      ")))
		}
	}

	// Exit code hint
	sb.WriteString("═══════════════════════════════════════════════════════════════\n")
	sb.WriteString("                       RECOMMENDATIONS\n")
	sb.WriteString("═══════════════════════════════════════════════════════════════\n\n")

	if severityCounts[checker.SeverityCritical] > 0 {
		sb.WriteString("⚠️  Critical issues found! These should be addressed immediately.\n\n")
	}
	if severityCounts[checker.SeverityHigh] > 0 {
		sb.WriteString("🛠️  High priority issues should be addressed in the next sprint.\n\n")
	}

	sb.WriteString("For more information on Zero-Trust in Kubernetes:\n")
	sb.WriteString("  - https://kubernetes.io/docs/concepts/security/\n")
	sb.WriteString("  - https://cloud.google.com/kubernetes-engine/docs/concepts/zero-trust\n")
	sb.WriteString("  - https://istio.io/latest/docs/concepts/security/\n")

	return sb.String()
}

// FormatJSON outputs results as JSON
func (r *Reporter) FormatJSON(result *checker.CheckResult) string {
	// Simple JSON formatting - in production use proper JSON library
	var sb strings.Builder
	sb.WriteString("{\n")
	sb.WriteString(fmt.Sprintf("  \"files_scanned\": %d,\n", result.FilesScanned))
	sb.WriteString(fmt.Sprintf("  \"total_findings\": %d,\n", len(result.Findings)))
	sb.WriteString("  \"findings\": [\n")

	for i, f := range result.Findings {
		sb.WriteString("    {\n")
		sb.WriteString(fmt.Sprintf("      \"resource\": \"%s\",\n", escapeJSON(f.Resource)))
		sb.WriteString(fmt.Sprintf("      \"kind\": \"%s\",\n", escapeJSON(f.Kind)))
		sb.WriteString(fmt.Sprintf("      \"rule\": \"%s\",\n", escapeJSON(f.Rule)))
		sb.WriteString(fmt.Sprintf("      \"severity\": \"%s\",\n", f.Severity))
		sb.WriteString(fmt.Sprintf("      \"message\": \"%s\",\n", escapeJSON(f.Message)))
		sb.WriteString(fmt.Sprintf("      \"fix\": \"%s\"\n", escapeJSON(f.Fix)))
		sb.WriteString("    }")
		if i < len(result.Findings)-1 {
			sb.WriteString(",")
		}
		sb.WriteString("\n")
	}

	sb.WriteString("  ]\n")
	sb.WriteString("}\n")

	return sb.String()
}

func indentLines(text, indent string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != "" {
			lines[i] = indent + line
		}
	}
	return strings.Join(lines, "\n")
}

func escapeJSON(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\t", "\\t")
	return s
}
