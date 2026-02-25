package checker

import (
	"fmt"
	"strings"
)

// Severity levels for findings
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	// SeverityInfo     Severity = "INFO"
)

// Finding represents a security check result
type Finding struct {
	Resource string
	Kind     string
	Rule     string
	Severity Severity
	Message  string
	Fix      string
}

// CheckResult contains all findings from validation
type CheckResult struct {
	Findings     []Finding
	FilesScanned int
	Errors       []error
}

// ResourceRef holds reference to a Kubernetes resource
type ResourceRef struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
}

// IsClusterScoped returns true if the resource is cluster-scoped
func (r *ResourceRef) IsClusterScoped() bool {
	clusterScopedKinds := []string{
		"ClusterRole",
		"ClusterRoleBinding",
		"Node",
		"PersistentVolume",
		"StorageClass",
		"VolumeAttachment",
	}
	for _, kind := range clusterScopedKinds {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

// GetResourceID returns a unique identifier for the resource
func (r *ResourceRef) GetResourceID() string {
	ns := r.Metadata.Namespace
	if ns == "" {
		ns = "default"
	}
	return fmt.Sprintf("%s/%s (%s)", r.Kind, r.Metadata.Name, ns)
}

// ResultAggregator aggregates findings by severity
func (cr *CheckResult) ResultAggregator() map[Severity][]Finding {
	result := make(map[Severity][]Finding)
	for _, f := range cr.Findings {
		result[f.Severity] = append(result[f.Severity], f)
	}
	return result
}

// GetCriticalCount returns count of critical findings
func (cr *CheckResult) GetCriticalCount() int {
	count := 0
	for _, f := range cr.Findings {
		if f.Severity == SeverityCritical {
			count++
		}
	}
	return count
}

// HasErrors returns true if there were any processing errors
func (cr *CheckResult) HasErrors() bool {
	return len(cr.Errors) > 0 || cr.GetCriticalCount() > 0
}

func normalizeKind(kind string) string {
	return strings.TrimSpace(kind)
}
