package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"k8s-zt-validator/internal/checker"
	"k8s-zt-validator/internal/reporter"
)

var (
	version    = "0.1.0"
	outputJSON bool
	quietMode  bool
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "k8s-zt-validator [flags] <yaml-file or directory>...",
		Short: "Kubernetes Zero-Trust Configuration Validator",
		Long: `A CLI tool that validates Kubernetes manifests for Zero-Trust security best practices.

Checks include:
  - NetworkPolicy configuration
  - Pod Security Standards (PSS)
  - RBAC configurations
  - Secrets management

Exit codes:
  0 - No critical or high severity findings
  1 - Critical or high severity findings found
  2 - Error during validation`,
		Version: version,
		Args:    cobra.MinimumNArgs(1),
		RunE:    runValidator,
	}

	rootCmd.Flags().BoolVarP(&outputJSON, "json", "j", false, "Output results as JSON")
	rootCmd.Flags().BoolVarP(&quietMode, "quiet", "q", false, "Only show findings, no summary")

	if err := rootCmd.Execute(); err != nil {
		os.Exit(2)
	}
}

func runValidator(cmd *cobra.Command, args []string) error {
	paths := args

	// Load manifests
	manifests, err := checker.LoadManifests(paths)
	if err != nil {
		return fmt.Errorf("failed to load manifests: %w", err)
	}

	if len(manifests) == 0 {
		fmt.Println("No Kubernetes manifests found")
		return nil
	}

	// Initialize checkers
	checkers := []checker.Checker{
		checker.NewNetworkPolicyChecker(),
		checker.NewPodSecurityChecker(),
		checker.NewRBACChecker(),
		checker.NewSecretsChecker(),
	}

	// Run all checkers
	var allResults []*checker.CheckResult
	for _, c := range checkers {
		result := c.Check(manifests)
		allResults = append(allResults, result)
	}

	// Aggregate results
	aggregated := aggregateResults(allResults)

	// Output results
	reporterInstance := reporter.NewReporter()

	if outputJSON {
		fmt.Print(reporterInstance.FormatJSON(aggregated))
	} else {
		fmt.Print(reporterInstance.FormatResult(aggregated))
	}

	// Exit code based on findings
	if aggregated.GetCriticalCount() > 0 {
		return fmt.Errorf("critical security issues found")
	}

	// Check for high severity
	highCount := 0
	for _, f := range aggregated.Findings {
		if f.Severity == checker.SeverityHigh {
			highCount++
		}
	}
	if highCount > 0 {
		return fmt.Errorf("high severity security issues found")
	}

	return nil
}

func aggregateResults(results []*checker.CheckResult) *checker.CheckResult {
	aggregated := &checker.CheckResult{
		Findings:     []checker.Finding{},
		FilesScanned: 0,
		Errors:       []error{},
	}

	for _, r := range results {
		aggregated.Findings = append(aggregated.Findings, r.Findings...)
		aggregated.FilesScanned += r.FilesScanned
		aggregated.Errors = append(aggregated.Errors, r.Errors...)
	}

	return aggregated
}
