# k8s-zt-validator

Kubernetes Zero-Trust Configuration Validator - A CLI tool for validating Kubernetes manifests against Zero-Trust security best practices.

## Overview

`k8s-zt-validator` analyzes Kubernetes YAML manifests and identifies security misconfigurations that violate Zero-Trust principles. It's designed for DevSecOps teams who want to enforce security at build/deploy time.

## Features

### Zero-Trust Validators

1. **NetworkPolicy Checker** (`ZT-NP-*`)
   - Validates presence of NetworkPolicies per namespace
   - Checks for explicit policyTypes (Ingress/Egress)
   - Ensures egress control (Zero-Trust requirement)

2. **Pod Security Checker** (`ZT-PS-*`)
   - Validates Pod Security Standards (PSS)
   - Checks securityContext configuration
   - Detects privilege escalation, host namespace usage
   - Validates capability drops

3. **RBAC Checker** (`ZT-RBAC-*`)
   - Detects wildcard permissions in Roles/ClusterRoles
   - Validates dangerous permissions (exec, attach, portforward)
   - Checks service account usage
   - Validates role bindings

4. **Secrets Checker** (`ZT-SEC-*`)
   - Detects hardcoded secrets in ConfigMaps
   - Validates Secret resource configurations
   - Checks environment variable security
   - Identifies plaintext secrets in manifests

## Installation

```bash
# Clone the repository
git clone https://github.com/itolkien/k8s-zt-validator.git
cd k8s-zt-validator

# Build
go build -o k8s-zt-validator ./cmd/validator

# Install
go install ./cmd/validator
```

## Usage

```bash
# Validate a single file
k8s-zt-validator deployment.yaml

# Validate multiple files
k8s-zt-validator deployment.yaml service.yaml configmap.yaml

# Validate entire directory
k8s-zt-validator ./manifests/

# Output as JSON
k8s-zt-validator --json ./manifests/

# Quiet mode (less verbose)
k8s-zt-validator --quiet ./manifests/
```

## Exit Codes

| Code | Description |
|------|-------------|
| 0 | No critical or high severity findings |
| 1 | Critical or high severity findings found |
| 2 | Error during validation |

## Example Output

```
═══════════════════════════════════════════════════════════════
                   ZERO-TRUST VALIDATION REPORT
═══════════════════════════════════════════════════════════════

Files Scanned: 3
Total Findings: 5

Summary:
  🔴 CRITICAL: 2
  🟠 HIGH: 2
  🟡 MEDIUM: 1

═══════════════════════════════════════════════════════════════
                         FINDINGS
═══════════════════════════════════════════════════════════════

━━━ CRITICAL (2) ━━━

📛 production/my-app (Deployment)
   Rule: ZT-PS-005
   Kind: Container
   Container 'nginx' runs as root (UID 0)

   Fix:
      Set runAsUser to a non-zero value (e.g., 10000)

📛 default/app-config (ConfigMap)
   Rule: ZT-SEC-005
   Kind: ConfigMap
   Potential secret pattern found in ConfigMap key 'db_password'

   Fix:
      Remove hardcoded secrets and use external secret management
```

## Integration

### GitHub Actions

```yaml
- name: Validate Kubernetes manifests
  uses: itolkien/k8s-zt-validator-action@v1
  with:
    manifests: './manifests/'
    fail-on: critical
```

### CI/CD Pipeline

```bash
# Add to your pipeline
k8s-zt-validator ./manifests/ || exit 1
```

## Rules Reference

### NetworkPolicy Rules

| Rule ID | Severity | Description |
|---------|----------|-------------|
| ZT-NP-001 | HIGH | No NetworkPolicy found in namespace |
| ZT-NP-002 | MEDIUM | NetworkPolicy has no spec |
| ZT-NP-003 | MEDIUM | NetworkPolicy doesn't define policyTypes |
| ZT-NP-004 | HIGH | NetworkPolicy missing Egress (not Zero-Trust) |

### Pod Security Rules

| Rule ID | Severity | Description |
|---------|----------|-------------|
| ZT-PS-001 | HIGH | No securityContext on Pod |
| ZT-PS-002 | HIGH | No securityContext on Container |
| ZT-PS-003 | CRITICAL | Container allows privilege escalation |
| ZT-PS-004 | HIGH | Container doesn't drop ALL capabilities |
| ZT-PS-005 | CRITICAL | Container runs as root |
| ZT-PS-006 | CRITICAL | Container uses hostPID |
| ZT-PS-007 | CRITICAL | Container uses hostNetwork |
| ZT-PS-008 | CRITICAL | Container uses hostIPC |

### RBAC Rules

| Rule ID | Severity | Description |
|---------|----------|-------------|
| ZT-RBAC-002 | HIGH | Wildcard verb (*) in Role |
| ZT-RBAC-003 | HIGH | Wildcard resource (*) in Role |
| ZT-RBAC-005 | CRITICAL | Dangerous permissions (exec, attach) |
| ZT-RBAC-007 | CRITICAL | Using default ServiceAccount |

### Secrets Rules

| Rule ID | Severity | Description |
|---------|----------|-------------|
| ZT-SEC-004 | CRITICAL | Sensitive data in ConfigMap |
| ZT-SEC-005 | CRITICAL | Secret pattern found in ConfigMap |
| ZT-SEC-006 | CRITICAL | Hardcoded secret in env var |
| ZT-SEC-007 | HIGH | Secret env var not using valueFrom |

## Development

### Running Tests

```bash
go test ./...
go test -v ./internal/checker/
```

### Adding New Checkers

1. Implement the `Checker` interface:

```go
type Checker interface {
    Check(manifests []map[string]interface{}) *CheckResult
}
```

2. Add checker to main.go:

```go
checkers := []checker.Checker{
    checker.NewNetworkPolicyChecker(),
    checker.NewPodSecurityChecker(),
    checker.NewRBACChecker(),
    checker.NewSecretsChecker(),
    // Add your new checker here
}
```

## License

MIT License - See LICENSE file for details.

## References

- [Kubernetes Security Documentation](https://kubernetes.io/docs/concepts/security/)
- [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Kubernetes Security Checklist](https://kubernetes.io/docs/concepts/security/security-checklist)
- [NIST Zero Trust Architecture (SP 800-207)](https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-207.pdf)
- [NIST Zero Trust Implementation Guide (SP 1800-35)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.1800-35.pdf)
