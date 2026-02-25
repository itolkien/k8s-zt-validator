package checker

import (
	"testing"
)

func TestNetworkPolicyChecker_MissingNetworkPolicy(t *testing.T) {
	// Create a test manifest with a deployment but no NetworkPolicy
	manifests := []map[string]interface{}{
		{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]interface{}{
				"name":      "my-app",
				"namespace": "production",
			},
			"spec": map[string]interface{}{
				"replicas": 3,
				"selector": map[string]interface{}{
					"matchLabels": map[string]interface{}{
						"app": "my-app",
					},
				},
				"template": map[string]interface{}{
					"metadata": map[string]interface{}{
						"labels": map[string]interface{}{
							"app": "my-app",
						},
					},
					"spec": map[string]interface{}{
						"containers": []interface{}{
							map[string]interface{}{
								"name":  "nginx",
								"image": "nginx:latest",
							},
						},
					},
				},
			},
		},
	}

	checker := NewNetworkPolicyChecker()
	result := checker.Check(manifests)

	// Should find missing NetworkPolicy
	if len(result.Findings) == 0 {
		t.Error("Expected finding for missing NetworkPolicy, got none")
	}

	found := false
	for _, f := range result.Findings {
		if f.Rule == "ZT-NP-001" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected rule ZT-NP-001 (missing NetworkPolicy)")
	}
}

func TestNetworkPolicyChecker_WithNetworkPolicy(t *testing.T) {
	// Create a test manifest with proper NetworkPolicy
	manifests := []map[string]interface{}{
		{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]interface{}{
				"name":      "my-app",
				"namespace": "production",
			},
			"spec": map[string]interface{}{
				"replicas": 3,
				"selector": map[string]interface{}{
					"matchLabels": map[string]interface{}{
						"app": "my-app",
					},
				},
				"template": map[string]interface{}{
					"metadata": map[string]interface{}{
						"labels": map[string]interface{}{
							"app": "my-app",
						},
					},
					"spec": map[string]interface{}{
						"containers": []interface{}{
							map[string]interface{}{
								"name":  "nginx",
								"image": "nginx:latest",
							},
						},
					},
				},
			},
		},
		{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata": map[string]interface{}{
				"name":      "deny-all",
				"namespace": "production",
			},
			"spec": map[string]interface{}{
				"podSelector": map[string]interface{}{},
				"policyTypes": []interface{}{"Ingress", "Egress"},
			},
		},
	}

	checker := NewNetworkPolicyChecker()
	result := checker.Check(manifests)

	// Should not find missing NetworkPolicy
	found := false
	for _, f := range result.Findings {
		if f.Rule == "ZT-NP-001" {
			found = true
			break
		}
	}
	if found {
		t.Error("Should not find missing NetworkPolicy when it exists")
	}
}

func TestPodSecurityChecker_MissingSecurityContext(t *testing.T) {
	manifests := []map[string]interface{}{
		{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]interface{}{
				"name":      "my-pod",
				"namespace": "default",
			},
			"spec": map[string]interface{}{
				"containers": []interface{}{
					map[string]interface{}{
						"name":  "nginx",
						"image": "nginx:latest",
					},
				},
			},
		},
	}

	checker := NewPodSecurityChecker()
	result := checker.Check(manifests)

	// Should find missing securityContext
	found := false
	for _, f := range result.Findings {
		if f.Rule == "ZT-PS-001" || f.Rule == "ZT-PS-002" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected finding for missing securityContext")
	}
}

func TestPodSecurityChecker_WithSecurityContext(t *testing.T) {
	manifests := []map[string]interface{}{
		{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]interface{}{
				"name":      "my-pod",
				"namespace": "default",
			},
			"spec": map[string]interface{}{
				"securityContext": map[string]interface{}{
					"runAsNonRoot":   true,
					"runAsUser":      10000,
					"seccompProfile": map[string]interface{}{"type": "RuntimeDefault"},
				},
				"containers": []interface{}{
					map[string]interface{}{
						"name":  "nginx",
						"image": "nginx:latest",
						"securityContext": map[string]interface{}{
							"allowPrivilegeEscalation": false,
							"readOnlyRootFilesystem":   true,
							"capabilities": map[string]interface{}{
								"drop": []interface{}{"ALL"},
							},
						},
					},
				},
			},
		},
	}

	checker := NewPodSecurityChecker()
	result := checker.Check(manifests)

	// Should not have critical or high findings
	for _, f := range result.Findings {
		if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
			t.Errorf("Unexpected %s finding: %s", f.Severity, f.Rule)
		}
	}
}

func TestRBACChecker_WildcardPermissions(t *testing.T) {
	manifests := []map[string]interface{}{
		{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "ClusterRole",
			"metadata": map[string]interface{}{
				"name": "admin-role",
			},
			"rules": []interface{}{
				map[string]interface{}{
					"verbs":     []interface{}{"*"},
					"resources": []interface{}{"*"},
					"apiGroups": []interface{}{"*"},
				},
			},
		},
	}

	checker := NewRBACChecker()
	result := checker.Check(manifests)

	// Should find wildcard permissions
	found := false
	for _, f := range result.Findings {
		if f.Rule == "ZT-RBAC-002" || f.Rule == "ZT-RBAC-003" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected finding for wildcard permissions")
	}
}

func TestSecretsChecker_HardcodedSecrets(t *testing.T) {
	manifests := []map[string]interface{}{
		{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]interface{}{
				"name":      "app-config",
				"namespace": "default",
			},
			"data": map[string]interface{}{
				"database_url": "postgres://user:secretpassword@localhost/db",
			},
		},
	}

	checker := NewSecretsChecker()
	result := checker.Check(manifests)

	// Should find hardcoded secret
	found := false
	for _, f := range result.Findings {
		if f.Rule == "ZT-SEC-005" {
			found = true
			break
		}
	}
	if !found {
		t.Error("Expected finding for hardcoded secret in ConfigMap")
	}
}

func TestCheckResult_GetCriticalCount(t *testing.T) {
	result := &CheckResult{
		Findings: []Finding{
			{Severity: SeverityCritical},
			{Severity: SeverityCritical},
			{Severity: SeverityHigh},
			{Severity: SeverityMedium},
		},
	}

	count := result.GetCriticalCount()
	if count != 2 {
		t.Errorf("Expected 2 critical findings, got %d", count)
	}
}

func TestResourceRef_GetResourceID(t *testing.T) {
	tests := []struct {
		ref      ResourceRef
		expected string
	}{
		{
			ref: ResourceRef{
				Kind: "Deployment",
				Metadata: struct {
					Name      string `yaml:"name"`
					Namespace string `yaml:"namespace"`
				}{
					Name:      "my-app",
					Namespace: "production",
				},
			},
			expected: "Deployment/my-app (production)",
		},
		{
			ref: ResourceRef{
				Kind: "Pod",
				Metadata: struct {
					Name      string `yaml:"name"`
					Namespace string `yaml:"namespace"`
				}{
					Name:      "test-pod",
					Namespace: "",
				},
			},
			expected: "Pod/test-pod (default)",
		},
	}

	for _, tt := range tests {
		result := tt.ref.GetResourceID()
		if result != tt.expected {
			t.Errorf("Expected %s, got %s", tt.expected, result)
		}
	}
}
