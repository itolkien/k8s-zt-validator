package checker

import (
	"fmt"
)

// RBACChecker validates RBAC configurations for Zero-Trust
type RBACChecker struct{}

// NewRBACChecker creates a new RBAC checker
func NewRBACChecker() *RBACChecker {
	return &RBACChecker{}
}

// Check validates RBAC configurations
func (c *RBACChecker) Check(manifests []map[string]interface{}) *CheckResult {
	result := &CheckResult{
		Findings:     []Finding{},
		FilesScanned: len(manifests),
	}

	// Collect Roles and ClusterRoles with their permissions
	roleBindings := make(map[string][]string) // subject -> roles

	for _, manifest := range manifests {
		ref := extractResourceRef(manifest)

		switch ref.Kind {
		case "Role", "ClusterRole":
			c.checkRole(manifest, ref, result)
		case "RoleBinding", "ClusterRoleBinding":
			c.checkRoleBinding(manifest, ref, result, roleBindings)
		case "ServiceAccount":
			c.checkServiceAccount(manifest, ref, result)
		}
	}

	// Check for default service account usage
	c.checkDefaultSAUsage(manifests, result)

	return result
}

func (c *RBACChecker) checkRole(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	rules, ok := manifest["rules"].([]interface{})
	if !ok || len(rules) == 0 {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     ref.Kind,
			Rule:     "ZT-RBAC-001",
			Severity: SeverityMedium,
			Message:  "Role/ClusterRole has no rules defined",
			Fix:      "Define specific rules for permissions",
		})
		return
	}

	// Check for wildcard permissions (dangerous)
	for i, r := range rules {
		rule, ok := r.(map[string]interface{})
		if !ok {
			continue
		}

		// Check for wildcard verbs
		if verbs, ok := rule["verbs"].([]interface{}); ok {
			for _, v := range verbs {
				if v == "*" {
					result.Findings = append(result.Findings, Finding{
						Resource: ref.GetResourceID(),
						Kind:     ref.Kind,
						Rule:     "ZT-RBAC-002",
						Severity: SeverityHigh,
						Message:  fmt.Sprintf("Rule %d has wildcard verb '*'", i+1),
						Fix:      "Use specific verbs instead of '*'",
					})
				}
			}
		}

		// Check for wildcard resources
		if resources, ok := rule["resources"].([]interface{}); ok {
			for _, res := range resources {
				if res == "*" {
					result.Findings = append(result.Findings, Finding{
						Resource: ref.GetResourceID(),
						Kind:     ref.Kind,
						Rule:     "ZT-RBAC-003",
						Severity: SeverityHigh,
						Message:  fmt.Sprintf("Rule %d has wildcard resource '*'", i+1),
						Fix:      "Use specific resources instead of '*'",
					})
				}
			}
		}

		// Check for wildcard apiGroups
		if apiGroups, ok := rule["apiGroups"].([]interface{}); ok {
			for _, ag := range apiGroups {
				if ag == "*" {
					result.Findings = append(result.Findings, Finding{
						Resource: ref.GetResourceID(),
						Kind:     ref.Kind,
						Rule:     "ZT-RBAC-004",
						Severity: SeverityMedium,
						Message:  fmt.Sprintf("Rule %d has wildcard apiGroup '*'", i+1),
						Fix:      "Use specific apiGroups instead of '*'",
					})
				}
			}
		}

		// Check for dangerous permissions
		if c.hasDangerousPermissions(rule) {
			result.Findings = append(result.Findings, Finding{
				Resource: ref.GetResourceID(),
				Kind:     ref.Kind,
				Rule:     "ZT-RBAC-005",
				Severity: SeverityCritical,
				Message:  fmt.Sprintf("Rule %d has dangerous permissions (exec, attach, portforward)", i+1),
				Fix:      "Restrict exec, attach, portforward permissions for production",
			})
		}
	}
}

func (c *RBACChecker) hasDangerousPermissions(rule map[string]interface{}) bool {
	dangerous := []string{"exec", "attach", "portforward", "proxy"}
	if resources, ok := rule["resources"].([]interface{}); ok {
		for _, res := range resources {
			for _, d := range dangerous {
				if res == d {
					return true
				}
			}
		}
	}
	return false
}

func (c *RBACChecker) checkRoleBinding(manifest map[string]interface{}, ref ResourceRef, result *CheckResult, roleBindings map[string][]string) {
	// Check subjects
	subjects, ok := manifest["subjects"].([]interface{})
	if !ok || len(subjects) == 0 {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     ref.Kind,
			Rule:     "ZT-RBAC-006",
			Severity: SeverityHigh,
			Message:  "RoleBinding has no subjects",
			Fix:      "Define specific subjects (users, groups, service accounts)",
		})
		return
	}

	// Check for default service account in non-default namespace
	for _, s := range subjects {
		subject, ok := s.(map[string]interface{})
		if !ok {
			continue
		}

		kind, _ := subject["kind"].(string)
		name, _ := subject["name"].(string)
		namespace, _ := subject["namespace"].(string)

		if kind == "ServiceAccount" && name == "default" && namespace != "" {
			result.Findings = append(result.Findings, Finding{
				Resource: ref.GetResourceID(),
				Kind:     ref.Kind,
				Rule:     "ZT-RBAC-007",
				Severity: SeverityCritical,
				Message:  "RoleBinding uses 'default' serviceAccount in non-default namespace",
				Fix:      "Create and use a dedicated service account",
			})
		}

		// Track subjects for analysis
		subjectKey := fmt.Sprintf("%s:%s:%s", kind, namespace, name)
		roleName, _ := manifest["roleRef"].(map[string]interface{})
		if roleName != nil {
			if rn, ok := roleName["name"].(string); ok {
				roleBindings[subjectKey] = append(roleBindings[subjectKey], rn)
			}
		}
	}

	// Check roleRef
	_, ok = manifest["roleRef"].(map[string]interface{})
	if !ok {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     ref.Kind,
			Rule:     "ZT-RBAC-008",
			Severity: SeverityMedium,
			Message:  "RoleBinding has no roleRef",
			Fix:      "Define roleRef to bind to a Role or ClusterRole",
		})
	}
}

func (c *RBACChecker) checkServiceAccount(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	// Check for automountServiceAccountToken
	metadata, _ := manifest["metadata"].(map[string]interface{})
	annotations, _ := metadata["annotations"].(map[string]interface{})

	// Check for explicit token mount configuration
	if annotations != nil {
		if _, ok := annotations["kubernetes.io/enforce-mountable-secrets"]; ok {
			// Good practice
		}
	}
}

func (c *RBACChecker) checkDefaultSAUsage(manifests []map[string]interface{}, result *CheckResult) {
	// Check if pods are using default service account without explicit configuration
	for _, manifest := range manifests {
		ref := extractResourceRef(manifest)

		if ref.Kind == "Pod" || ref.Kind == "Deployment" || ref.Kind == "StatefulSet" || ref.Kind == "DaemonSet" {
			spec, ok := manifest["spec"].(map[string]interface{})
			if !ok {
				continue
			}

			// Check serviceAccountName
			saName, hasSA := spec["serviceAccountName"].(string)
			if !hasSA || saName == "" {
				// Using default SA
				result.Findings = append(result.Findings, Finding{
					Resource: ref.GetResourceID(),
					Kind:     ref.Kind,
					Rule:     "ZT-RBAC-009",
					Severity: SeverityLow,
					Message:  "No serviceAccountName specified - using default",
					Fix:      "Specify a dedicated serviceAccountName",
				})
			} else if saName == "default" && ref.Metadata.Namespace != "" && ref.Metadata.Namespace != "default" {
				result.Findings = append(result.Findings, Finding{
					Resource: ref.GetResourceID(),
					Kind:     ref.Kind,
					Rule:     "ZT-RBAC-010",
					Severity: SeverityMedium,
					Message:  "Using 'default' serviceAccount in non-default namespace",
					Fix:      "Create and use a dedicated service account",
				})
			}

			// Check automountServiceAccountToken
			if automount, ok := spec["automountServiceAccountToken"].(bool); ok && automount {
				result.Findings = append(result.Findings, Finding{
					Resource: ref.GetResourceID(),
					Kind:     ref.Kind,
					Rule:     "ZT-RBAC-011",
					Severity: SeverityMedium,
					Message:  "Service account tokens are automatically mounted",
					Fix:      "Set automountServiceAccountToken: false if not needed",
				})
			}
		}
	}
}
