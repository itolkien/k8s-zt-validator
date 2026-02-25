package checker

import "fmt"

// PodSecurityChecker validates Pod Security Standards
type PodSecurityChecker struct{}

// NewPodSecurityChecker creates a new PodSecurity checker
func NewPodSecurityChecker() *PodSecurityChecker {
	return &PodSecurityChecker{}
}

// Check validates pods for Pod Security Standards (PSS)
func (c *PodSecurityChecker) Check(manifests []map[string]interface{}) *CheckResult {
	result := &CheckResult{
		Findings:     []Finding{},
		FilesScanned: len(manifests),
	}

	for _, manifest := range manifests {
		ref := extractResourceRef(manifest)

		// Check Pod directly
		if ref.Kind == "Pod" {
			c.checkPodSpec(manifest, ref, result)
		}

		// Check Pod templates in Workloads
		if ref.Kind == "Deployment" || ref.Kind == "StatefulSet" || ref.Kind == "DaemonSet" {
			c.checkWorkloadPodTemplate(manifest, ref, result)
		}
	}

	return result
}

func (c *PodSecurityChecker) checkPodSpec(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	spec, ok := manifest["spec"].(map[string]interface{})
	if !ok {
		return
	}

	// Check securityContext
	securityContext, hasSecCtx := spec["securityContext"].(map[string]interface{})
	if !hasSecCtx {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     ref.Kind,
			Rule:     "ZT-PS-001",
			Severity: SeverityHigh,
			Message:  "No securityContext defined",
			Fix:      "Add securityContext to pod spec:\nsecurityContext:\n  runAsNonRoot: true\n  runAsUser: 10000\n  fsGroup: 20000\n  seccompProfile:\n    type: RuntimeDefault",
		})
	} else {
		c.validateSecurityContext(securityContext, ref, result)
	}

	// Check container security
	containers, ok := spec["containers"].([]interface{})
	if ok {
		for i, ct := range containers {
			container, ok := ct.(map[string]interface{})
			if !ok {
				continue
			}
			c.checkContainerSecurity(container, ref, i, result)
		}
	}

	// Check init containers
	initContainers, ok := spec["initContainers"].([]interface{})
	if ok {
		for i, ct := range initContainers {
			container, ok := ct.(map[string]interface{})
			if !ok {
				continue
			}
			c.checkContainerSecurity(container, ref, i, result)
		}
	}
}

func (c *PodSecurityChecker) checkWorkloadPodTemplate(manifest map[string]interface{}, ref ResourceRef, result *CheckResult) {
	spec, ok := manifest["spec"].(map[string]interface{})
	if !ok {
		return
	}

	// Get template
	template, ok := spec["template"].(map[string]interface{})
	if !ok {
		return
	}

	templateMeta, _ := template["metadata"].(map[string]interface{})

	// Create a mock ref for the pod template
	podRef := ResourceRef{
		APIVersion: ref.APIVersion,
		Kind:       "Pod",
	}
	if templateMeta != nil {
		if name, ok := templateMeta["name"].(string); ok {
			podRef.Metadata.Name = name
		}
	}
	podRef.Metadata.Name = fmt.Sprintf("%s-pod-template", ref.Metadata.Name)
	podRef.Metadata.Namespace = ref.Metadata.Namespace

	c.checkPodSpec(template, podRef, result)
}

func (c *PodSecurityChecker) checkContainerSecurity(container map[string]interface{}, podRef ResourceRef, containerIndex int, result *CheckResult) {
	containerName := "container"
	if name, ok := container["name"].(string); ok {
		containerName = name
	}

	resourceID := fmt.Sprintf("%s/%s", podRef.GetResourceID(), containerName)

	// Check for securityContext
	securityContext, hasSecCtx := container["securityContext"].(map[string]interface{})
	if !hasSecCtx {
		result.Findings = append(result.Findings, Finding{
			Resource: resourceID,
			Kind:     "Container",
			Rule:     "ZT-PS-002",
			Severity: SeverityHigh,
			Message:  fmt.Sprintf("Container '%s' has no securityContext", containerName),
			Fix:      "Add securityContext to container:\nsecurityContext:\n  allowPrivilegeEscalation: false\n  readOnlyRootFilesystem: true\n  runAsNonRoot: true\n  capabilities:\n    drop:\n      - ALL",
		})
	} else {
		// Check specific security context fields
		if allowPrivilegeEscalation, ok := securityContext["allowPrivilegeEscalation"].(bool); ok && allowPrivilegeEscalation {
			result.Findings = append(result.Findings, Finding{
				Resource: resourceID,
				Kind:     "Container",
				Rule:     "ZT-PS-003",
				Severity: SeverityCritical,
				Message:  fmt.Sprintf("Container '%s' allows privilege escalation", containerName),
				Fix:      "Set allowPrivilegeEscalation: false",
			})
		}

		if capabilities, ok := securityContext["capabilities"].(map[string]interface{}); ok {
			if drop, ok := capabilities["drop"].([]interface{}); ok {
				hasDropAll := false
				for _, d := range drop {
					if d == "ALL" {
						hasDropAll = true
						break
					}
				}
				if !hasDropAll {
					result.Findings = append(result.Findings, Finding{
						Resource: resourceID,
						Kind:     "Container",
						Rule:     "ZT-PS-004",
						Severity: SeverityHigh,
						Message:  fmt.Sprintf("Container '%s' does not drop all capabilities", containerName),
						Fix:      "Add capabilities.drop: [\"ALL\"]",
					})
				}
			}
		}

		// Check for root user
		if runAsUser, ok := securityContext["runAsUser"].(int64); ok && runAsUser == 0 {
			result.Findings = append(result.Findings, Finding{
				Resource: resourceID,
				Kind:     "Container",
				Rule:     "ZT-PS-005",
				Severity: SeverityCritical,
				Message:  fmt.Sprintf("Container '%s' runs as root (UID 0)", containerName),
				Fix:      "Set runAsUser to a non-zero value (e.g., 10000)",
			})
		}
	}

	// Check for host namespaces
	hostPID, _ := container["hostPID"].(bool)
	hostNetwork, _ := container["hostNetwork"].(bool)
	hostIPC, _ := container["hostIPC"].(bool)

	if hostPID {
		result.Findings = append(result.Findings, Finding{
			Resource: resourceID,
			Kind:     "Container",
			Rule:     "ZT-PS-006",
			Severity: SeverityCritical,
			Message:  fmt.Sprintf("Container '%s' uses host PID namespace", containerName),
			Fix:      "Remove hostPID: true",
		})
	}
	if hostNetwork {
		result.Findings = append(result.Findings, Finding{
			Resource: resourceID,
			Kind:     "Container",
			Rule:     "ZT-PS-007",
			Severity: SeverityCritical,
			Message:  fmt.Sprintf("Container '%s' uses host network", containerName),
			Fix:      "Remove hostNetwork: true",
		})
	}
	if hostIPC {
		result.Findings = append(result.Findings, Finding{
			Resource: resourceID,
			Kind:     "Container",
			Rule:     "ZT-PS-008",
			Severity: SeverityCritical,
			Message:  fmt.Sprintf("Container '%s' uses host IPC namespace", containerName),
			Fix:      "Remove hostIPC: true",
		})
	}
}

func (c *PodSecurityChecker) validateSecurityContext(securityContext map[string]interface{}, ref ResourceRef, result *CheckResult) {
	// Check runAsNonRoot
	if runAsNonRoot, ok := securityContext["runAsNonRoot"].(bool); ok && !runAsNonRoot {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     ref.Kind,
			Rule:     "ZT-PS-009",
			Severity: SeverityMedium,
			Message:  "runAsNonRoot is set to false",
			Fix:      "Set runAsNonRoot: true",
		})
	}

	// Check seccompProfile
	if _, ok := securityContext["seccompProfile"].(map[string]interface{}); !ok {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     ref.Kind,
			Rule:     "ZT-PS-010",
			Severity: SeverityLow,
			Message:  "No seccompProfile defined",
			Fix:      "Add seccompProfile:\n  type: RuntimeDefault",
		})
	}

	// Check sysctls (dangerous)
	if sysctls, ok := securityContext["sysctls"].([]interface{}); ok && len(sysctls) > 0 {
		result.Findings = append(result.Findings, Finding{
			Resource: ref.GetResourceID(),
			Kind:     ref.Kind,
			Rule:     "ZT-PS-011",
			Severity: SeverityHigh,
			Message:  "Custom sysctls defined - potentially dangerous",
			Fix:      "Avoid custom sysctls in production",
		})
	}
}
