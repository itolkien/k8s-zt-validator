package checker

import (
	"fmt"
	"regexp"
	"strings"
)

// SecretsChecker checks for hardcoded secrets and insecure secret handling
type SecretsChecker struct{}

// NewSecretsChecker creates a new Secrets checker
func NewSecretsChecker() *SecretsChecker {
	return &SecretsChecker{}
}

// Common secret patterns
var (
	awsAccessKeyRegex     = regexp.MustCompile(`(?i)(aws_access_key_id|aws_secret_access_key|aws_session_token)[\s]*[=:][\s]*['"]?[A-Z0-9]{20,}`)
	awsSecretRegex        = regexp.MustCompile(`(?i)aws_secret[\s_-]?access[\s_-]?key[\s]*[=:][\s]*['"]?[A-Za-z0-9/+=]{40}`)
	apiKeyRegex           = regexp.MustCompile(`(?i)(api[_-]?key|apikey)[\s]*[=:][\s]*['"]?[A-Za-z0-9]{16,}`)
	privateKeyRegex       = regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)
	githubTokenRegex      = regexp.MustCompile(`(?i)(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}`)
	genericTokenRegex     = regexp.MustCompile(`(?i)(token|secret|password|passwd|pwd)[\s]*[=:][\s]*['"]?[A-Za-z0-9_-]{8,}`)
	dbPasswordRegex       = regexp.MustCompile(`(?i)(db[_-]?password|mysql[_-]?password|postgres[_-]?password|mongodb[_-]?password)[\s]*[=:][\s]*['"]?[^\s'"]{8,}`)
	connectionStringRegex = regexp.MustCompile(`(?i)(mongodb|mysql|postgres|redis)://[^\s]+`)
	basicAuthRegex        = regexp.MustCompile(`(?i)authorization[\s]*:[\s]*basic[\s]+[A-Za-z0-9+/=]+`)
	bearerTokenRegex      = regexp.MustCompile(`(?i)authorization[\s]*:[\s]*bearer[\s]+[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
)

// Check scans manifests for hardcoded secrets and insecure patterns
func (c *SecretsChecker) Check(manifests []map[string]interface{}) *CheckResult {
	result := &CheckResult{
		Findings:     []Finding{},
		FilesScanned: len(manifests),
	}

	for _, manifest := range manifests {
		ref := extractResourceRef(manifest)

		// Check for Secret resources
		if ref.Kind == "Secret" {
			c.checkSecret(manifest, ref, result)
		}

		// Check ConfigMap for sensitive data
		if ref.Kind == "ConfigMap" {
			c.checkConfigMap(manifest, ref, result)
		}

		// Check Podspec for env vars with secrets
		if ref.Kind == "Pod" || ref.Kind == "Deployment" || ref.Kind == "StatefulSet" || ref.Kind == "DaemonSet" {
			c.checkEnvVars(manifest, ref, result)
		}
	}

	return result
}

func (c *SecretsChecker) checkSecret(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	data, ok := manifest["data"].(map[string]interface{})
	if !ok {
		return
	}

	// Check for missing type
	secretType, _ := manifest["type"].(string)
	if secretType == "" {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     "Secret",
			Rule:     "ZT-SEC-001",
			Severity: SeverityLow,
			Message:  "Secret has no type specified",
			Fix:      "Specify a secret type (Opaque, kubernetes.io/tls, etc.)",
		})
	}

	// Check for potential plaintext secrets
	for key := range data {
		lowerKey := strings.ToLower(key)
		if strings.Contains(lowerKey, "password") || strings.Contains(lowerKey, "token") ||
			strings.Contains(lowerKey, "secret") || strings.Contains(lowerKey, "key") {
			// Check if value looks like plaintext
			if val, ok := data[key].(string); ok && len(val) > 0 {
				// Base64 encoded values should be decoded first
				// This is a basic check - in real scenario we'd decode
				if len(val) < 20 && !strings.Contains(val, "==") {
					result.Findings = append(result.Findings, Finding{
						Resource: fmt.Sprintf("%s/%s", ref.GetResourceID(), key),
						Kind:     "Secret",
						Rule:     "ZT-SEC-002",
						Severity: SeverityMedium,
						Message:  fmt.Sprintf("Secret key '%s' may contain plaintext value", key),
						Fix:      "Ensure secrets are properly encrypted and use external secret management",
					})
				}
			}
		}
	}

	// Check annotations for secret management
	metadata, _ := manifest["metadata"].(map[string]interface{})
	annotations, _ := metadata["annotations"].(map[string]interface{})

	hasExternalSecret := false
	if annotations != nil {
		for key := range annotations {
			if strings.Contains(strings.ToLower(key), "external-secret") ||
				strings.Contains(strings.ToLower(key), "secrets-store") ||
				strings.Contains(strings.ToLower(key), "vault") {
				hasExternalSecret = true
			}
		}
	}

	if !hasExternalSecret && secretType == "Opaque" {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     "Secret",
			Rule:     "ZT-SEC-003",
			Severity: SeverityMedium,
			Message:  "Secret is not managed by external secret store",
			Fix:      "Consider using External Secrets Operator, Vault, or AWS Secrets Manager",
		})
	}
}

func (c *SecretsChecker) checkConfigMap(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	// Check for sensitive data in ConfigMap
	data, ok := manifest["data"].(map[string]interface{})
	if !ok {
		return
	}

	for key, value := range data {
		valueStr, ok := value.(string)
		if !ok {
			continue
		}

		// Check for sensitive key names
		lowerKey := strings.ToLower(key)
		sensitive := []string{"password", "token", "secret", "key", "credential", "api_key", "apikey"}

		for _, s := range sensitive {
			if strings.Contains(lowerKey, s) {
				result.Findings = append(result.Findings, Finding{
					Resource: fmt.Sprintf("%s/%s", ref.GetResourceID(), key),
					Kind:     "ConfigMap",
					Rule:     "ZT-SEC-004",
					Severity: SeverityCritical,
					Message:  fmt.Sprintf("Sensitive data '%s' found in ConfigMap", key),
					Fix:      "Move sensitive data to Secret or external secret store",
				})
				break
			}
		}

		// Check for secret patterns in values
		if c.containsSecretPattern(valueStr) {
			result.Findings = append(result.Findings, Finding{
				Resource: fmt.Sprintf("%s/%s", ref.GetResourceID(), key),
				Kind:     "ConfigMap",
				Rule:     "ZT-SEC-005",
				Severity: SeverityCritical,
				Message:  fmt.Sprintf("Potential secret pattern found in ConfigMap key '%s'", key),
				Fix:      "Remove hardcoded secrets and use external secret management",
			})
		}
	}
}

func (c *SecretsChecker) checkEnvVars(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	// Get spec
	spec := getSpec(manifest)
	if spec == nil {
		return
	}

	// Check containers
	containers, _ := spec["containers"].([]interface{})
	for _, ct := range containers {
		container, ok := ct.(map[string]interface{})
		if !ok {
			continue
		}

		c.checkContainerEnvVars(container, ref, result)
	}

	// Check init containers
	initContainers, _ := spec["initContainers"].([]interface{})
	for _, ic := range initContainers {
		container, ok := ic.(map[string]interface{})
		if !ok {
			continue
		}

		c.checkContainerEnvVars(container, ref, result)
	}
}

func (c *SecretsChecker) checkContainerEnvVars(container map[string]interface{}, podRef ResourceRef, result *CheckResult) {
	containerName := "container"
	if name, ok := container["name"].(string); ok {
		containerName = name
	}

	env, ok := container["env"].([]interface{})
	if !ok {
		return
	}

	for _, e := range env {
		envVar, ok := e.(map[string]interface{})
		if !ok {
			continue
		}

		envName, _ := envVar["name"].(string)

		// Check for valueFrom (preferred for secrets)
		valueFrom, _ := envVar["valueFrom"].(map[string]interface{})

		// Check for direct value (insecure)
		if value, ok := envVar["value"].(string); ok {
			if c.containsSecretPattern(value) {
				result.Findings = append(result.Findings, Finding{
					Resource: fmt.Sprintf("%s/%s/%s", podRef.GetResourceID(), containerName, envName),
					Kind:     "EnvVar",
					Rule:     "ZT-SEC-006",
					Severity: SeverityCritical,
					Message:  fmt.Sprintf("Hardcoded secret in env var '%s'", envName),
					Fix:      "Use valueFrom with SecretKeyRef or external secret store",
				})
			}

			// Check for common secret env var names
			lowerName := strings.ToLower(envName)
			sensitive := []string{"password", "token", "secret", "key", "credential", "api_key"}
			for _, s := range sensitive {
				if strings.Contains(lowerName, s) && !strings.Contains(lowerName, "file") {
					result.Findings = append(result.Findings, Finding{
						Resource: fmt.Sprintf("%s/%s/%s", podRef.GetResourceID(), containerName, envName),
						Kind:     "EnvVar",
						Rule:     "ZT-SEC-007",
						Severity: SeverityHigh,
						Message:  fmt.Sprintf("Potential secret '%s' not using valueFrom", envName),
						Fix:      "Use valueFrom with SecretKeyRef for secrets",
					})
					break
				}
			}
		}

		// Check for configMapKeyRef (good)
		if valueFrom != nil {
			if _, ok := valueFrom["configMapKeyRef"].(map[string]interface{}); ok {
				// Check if the ConfigMap key might contain sensitive data
				result.Findings = append(result.Findings, Finding{
					Resource: fmt.Sprintf("%s/%s/%s", podRef.GetResourceID(), containerName, envName),
					Kind:     "EnvVar",
					Rule:     "ZT-SEC-008",
					Severity: SeverityLow,
					Message:  fmt.Sprintf("Env var '%s' references ConfigMap - verify data is not sensitive", envName),
					Fix:      "Ensure ConfigMap does not contain sensitive data",
				})
			}
		}
	}

	// Check envFrom
	envFrom, _ := container["envFrom"].([]interface{})
	for _, ef := range envFrom {
		efMap, ok := ef.(map[string]interface{})
		if !ok {
			continue
		}

		if _, ok := efMap["configMapRef"].(map[string]interface{}); ok {
			result.Findings = append(result.Findings, Finding{
				Resource: fmt.Sprintf("%s/%s", podRef.GetResourceID(), containerName),
				Kind:     "Container",
				Rule:     "ZT-SEC-009",
				Severity: SeverityLow,
				Message:  "Container uses envFrom with ConfigMap - verify no sensitive data",
				Fix:      "Use SecretRef instead of ConfigMapRef for sensitive data",
			})
		}
	}
}

func (c *SecretsChecker) containsSecretPattern(value string) bool {
	patterns := []*regexp.Regexp{
		awsAccessKeyRegex,
		awsSecretRegex,
		apiKeyRegex,
		privateKeyRegex,
		githubTokenRegex,
		genericTokenRegex,
		dbPasswordRegex,
		connectionStringRegex,
		basicAuthRegex,
		bearerTokenRegex,
	}

	for _, pattern := range patterns {
		if pattern.MatchString(value) {
			return true
		}
	}

	return false
}

func getSpec(manifest map[string]interface{}) map[string]interface{} {
	spec, ok := manifest["spec"].(map[string]interface{})
	if ok {
		return spec
	}

	// Check for workload templates (Deployment, StatefulSet, etc.)
	template, ok := manifest["spec"].(map[string]interface{})
	if ok {
		if podTemplate, ok := template["template"].(map[string]interface{}); ok {
			if podSpec, ok := podTemplate["spec"].(map[string]interface{}); ok {
				return podSpec
			}
		}
	}

	return nil
}
