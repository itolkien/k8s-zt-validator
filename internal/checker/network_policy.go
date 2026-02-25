package checker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Checker interface for all validators
type Checker interface {
	Check(manifests []map[string]interface{}) *CheckResult
}

// NetworkPolicyChecker validates Kubernetes NetworkPolicies for Zero-Trust
type NetworkPolicyChecker struct{}

// NewNetworkPolicyChecker creates a new NetworkPolicy checker
func NewNetworkPolicyChecker() *NetworkPolicyChecker {
	return &NetworkPolicyChecker{}
}

// Check validates Kubernetes manifests for network policy compliance
func (c *NetworkPolicyChecker) Check(manifests []map[string]interface{}) *CheckResult {
	result := &CheckResult{
		Findings:     []Finding{},
		FilesScanned: len(manifests),
	}

	// Collect all namespaces from deployments
	namespaces := make(map[string]bool)
	_ = namespaces

	for _, manifest := range manifests {
		ref := extractResourceRef(manifest)
		if ref.Kind == "Namespace" {
			namespaces[ref.Metadata.Name] = true
		}
		if ref.Kind == "Deployment" || ref.Kind == "StatefulSet" || ref.Kind == "DaemonSet" {
			ns := ref.Metadata.Namespace
			if ns == "" {
				ns = "default"
			}
			namespaces[ns] = true
		}
	}

	// Check if NetworkPolicy exists for each namespace
	networkPolicies := make(map[string]bool)
	for _, manifest := range manifests {
		ref := extractResourceRef(manifest)
		if ref.Kind == "NetworkPolicy" {
			ns := ref.Metadata.Namespace
			if ns == "" {
				ns = "default"
			}
			networkPolicies[ns] = true
		}
	}

	// Report missing NetworkPolicies
	for ns := range namespaces {
		if !networkPolicies[ns] {
			result.Findings = append(result.Findings, Finding{
				Resource: ns,
				Kind:     "Namespace",
				Rule:     "ZT-NP-001",
				Severity: SeverityHigh,
				Message:  fmt.Sprintf("No NetworkPolicy found in namespace '%s'", ns),
				Fix:      "Create a NetworkPolicy to restrict traffic between pods. Example:\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny\n  namespace: " + ns + "\nspec:\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress",
			})
		}
	}

	// Check existing NetworkPolicies for best practices
	for _, manifest := range manifests {
		ref := extractResourceRef(manifest)
		if ref.Kind == "NetworkPolicy" {
			c.checkNetworkPolicySpec(manifest, ref, result)
		}
	}

	return result
}

func (c *NetworkPolicyChecker) checkNetworkPolicySpec(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	spec, ok := manifest["spec"].(map[string]interface{})
	if !ok {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     "NetworkPolicy",
			Rule:     "ZT-NP-002",
			Severity: SeverityMedium,
			Message:  "NetworkPolicy has no spec defined",
			Fix:      "Define spec with podSelector and policyTypes",
		})
		return
	}

	// Check policyTypes
	policyTypes, ok := spec["policyTypes"].([]interface{})
	if !ok {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     "NetworkPolicy",
			Rule:     "ZT-NP-003",
			Severity: SeverityMedium,
			Message:  "NetworkPolicy does not define policyTypes",
			Fix:      "Explicitly define policyTypes: [Ingress, Egress]",
		})
	}

	// Check for egress rules (Zero-Trust requires egress control)
	hasEgress := false
	if policyTypes != nil {
		for _, pt := range policyTypes {
			if pt == "Egress" {
				hasEgress = true
				break
			}
		}
	}

	if !hasEgress {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     "NetworkPolicy",
			Rule:     "ZT-NP-004",
			Severity: SeverityHigh,
			Message:  "NetworkPolicy does not include Egress - not following Zero-Trust",
			Fix:      "Add 'Egress' to policyTypes and define egress rules",
		})
	}

	// Check for default deny ingress
	ps, _ := spec["podSelector"].(map[string]interface{})
	if len(ps) == 0 {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     "NetworkPolicy",
			Rule:     "ZT-NP-005",
			Severity: SeverityLow,
			Message:  "NetworkPolicy uses empty podSelector (applies to all pods)",
			Fix:      "Use specific pod selectors for micro-segmentation",
		})
	}
}

// LoadManifests loads Kubernetes manifests from files
func LoadManifests(paths []string) ([]map[string]interface{}, error) {
	var manifests []map[string]interface{}

	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("failed to stat path %s: %w", path, err)
		}

		if info.IsDir() {
			files, err := os.ReadDir(path)
			if err != nil {
				return nil, fmt.Errorf("failed to read directory %s: %w", path, err)
			}
			for _, f := range files {
				if filepath.Ext(f.Name()) == ".yaml" || filepath.Ext(f.Name()) == ".yml" {
					filePath := filepath.Join(path, f.Name())
					m, err := loadYAMLFile(filePath)
					if err != nil {
						continue
					}
					manifests = append(manifests, m...)
				}
			}
		} else {
			m, err := loadYAMLFile(path)
			if err != nil {
				return nil, err
			}
			manifests = append(manifests, m...)
		}
	}

	return manifests, nil
}

func loadYAMLFile(path string) ([]map[string]interface{}, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var manifests []map[string]interface{}
	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	for {
		var doc map[string]interface{}
		err := decoder.Decode(&doc)
		if err != nil {
			break
		}
		if doc != nil {
			manifests = append(manifests, doc)
		}
	}

	return manifests, nil
}

func extractResourceRef(manifest map[string]interface{}) ResourceRef {
	var ref ResourceRef
	apiVersion, _ := manifest["apiVersion"].(string)
	kind, _ := manifest["kind"].(string)
	metadata, _ := manifest["metadata"].(map[string]interface{})

	ref.APIVersion = apiVersion
	ref.Kind = kind

	if metadata != nil {
		if name, ok := metadata["name"].(string); ok {
			ref.Metadata.Name = name
		}
		if ns, ok := metadata["namespace"].(string); ok {
			ref.Metadata.Namespace = ns
		}
	}

	return ref
}
