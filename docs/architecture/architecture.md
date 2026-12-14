# LSVF System Architecture

## 1. Overview

The Linux Security Validation Framework (LSVF) is a
modular cybersecurity assessment and remediation
framework designed to evaluate Linux security controls,
identify configuration deviations, automate corrective
actions, and generate verifiable evidence.

Framework reference version: v0.6.0

## 2. Architectural Objectives

- Centralized security assessment.
- Secure remote command execution.
- Declarative security control definitions.
- Automated and explicitly authorized remediation.
- Separation of assessment and remediation operations.
- Reproducible security validation.
- Structured and integrity-verifiable reporting.
- Modular and maintainable software design.

## 3. Architectural Style

LSVF implements a modular, layered architecture with
centralized orchestration and remote execution.

No custom persistent LSVF agent is required on the
target system. Selected controls rely on locally
installed assessment helper scripts.

The assessment and remediation engines operate as
separate components, allowing security configurations
to be evaluated without automatically modifying them.

## 4. Physical Architecture

The experimental environment consists of two virtual
machines deployed using Oracle VirtualBox.

| Component | Controller | Target |
|-----------|------------|--------|
| Operating system | Ubuntu Server 26.04.1 LTS | Ubuntu Server 26.04.1 LTS |
| Hostname | controller | target |
| Host-only IP | 192.168.56.10 | 192.168.56.20 |
| Virtual CPUs | 2 | 2 |
| Observed RAM | 3.3 GiB | 1.6 GiB |
| Virtual disk capacity | 10 GB | 10 GB |
| Python version | 3.14.4 | 3.14.4 |
| Primary role | Orchestration | Security assessment target |

Both virtual machines use NAT for external connectivity
and a dedicated host-only network for communication.

## 5. Logical Architecture

```mermaid
flowchart TD
    CLI[LSVF CLI]
    ORCH[Orchestration Layer]
    ASSESS[Assessment Engine]
    REMED[Remediation Engine]
    CATALOG[YAML Control Catalog]
    PLAYBOOKS[Ansible Playbooks]
    EXEC[Remote Executor]
    SSH[Paramiko SSH Connection]
    ANSIBLE[Ansible Executor]
    REPORT[Reporting Engine]
    JSON[JSON Reports]
    HTML[HTML Reports]
    HASH[SHA-256 Checksums]
    TARGET[Linux Target]

    CLI --> ORCH
    ORCH --> ASSESS
    ORCH --> REMED
    CATALOG --> ASSESS
    PLAYBOOKS --> REMED
    ASSESS --> EXEC
    EXEC --> SSH
    SSH --> TARGET
    REMED --> ANSIBLE
    ANSIBLE --> TARGET
    ASSESS --> REPORT
    REMED --> REPORT
    REPORT --> JSON
    REPORT --> HTML
    REPORT --> HASH
```

## 6. Architectural Layers

### 6.1 Presentation Layer

Provides a command-line interface for security
assessment, remediation, and report generation.

### 6.2 Orchestration Layer

Coordinates target selection, control evaluation,
remediation selection, execution, and verification.

### 6.3 Assessment Layer

Evaluates declarative security controls against the
effective configuration of the target system.

Each control produces one of three possible states:

- PASS: The evaluated condition satisfies the policy.
- FAIL: The evaluated condition violates the policy.
- ERROR: The condition could not be reliably evaluated.

### 6.4 Communication Layer

Provides authenticated SSH communication using
Paramiko and trusted SSH host keys.

### 6.5 Remediation Layer

Executes approved Ansible playbooks associated with
supported security controls.

Remediation supports two operating modes:

- CHECK: Ansible check-mode execution.
- APPLY: Explicit execution of corrective actions.

### 6.6 Reporting Layer

Generates structured JSON reports and standalone
HTML reports with SHA-256 checksum sidecars.

Reports include control results, compliance metrics,
execution metadata, and remediation outcomes.

### 6.7 Validation Layer

Uses Pytest to validate framework behavior through
automated unit and integration tests.

## 7. Security Architecture

The framework incorporates the following mechanisms:

- SSH public-key authentication.
- Strict SSH host-key verification.
- Restricted passwordless assessment privileges.
- Explicit authorization for remediation.
- Separate assessment and remediation inventories.
- Validation of remediation target identity.
- Remediation playbook allowlisting.
- Restricted report and evidence permissions.
- SHA-256 integrity verification.
- HTML output escaping.
- Configuration backups for selected remediations.
- Post-remediation security assessment.

## 8. Implementation Scope

The reference implementation provides:

- 20 security controls.
- 6 security control categories.
- 10 automated remediation playbooks.
- 471 passing automated tests.
- JSON and HTML reporting.
- SHA-256 report integrity verification.

## 9. Design Constraints

The reference implementation was validated in a
controlled two-VM laboratory environment.

The current implementation does not claim universal
Linux distribution compatibility, complete CIS
benchmark compliance, enterprise-scale performance,
or cryptographic report authenticity.

SHA-256 checksums provide integrity verification
against a trusted reference digest, not digital
signature-based authentication.

## 10. Technology Stack

| Technology | Purpose |
|------------|---------|
| Python | Framework implementation |
| Paramiko | SSH communication |
| Ansible Core | Automated remediation |
| PyYAML | Declarative configuration |
| Pytest | Automated validation |
| Pytest-cov | Code coverage measurement |
| Jinja2 | HTML report generation |
| Rich | Command-line presentation |
| Git | Version control |
| GitHub | Source code repository |
| VirtualBox | Experimental virtualization |

