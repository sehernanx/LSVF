# LSVF Conclusions and Limitations

## 1. Project Overview

The Linux Security Validation Framework (LSVF)
was developed as a cybersecurity intervention
project to automate security configuration
assessment, controlled remediation and
technical evidence generation in Linux systems.

The project integrates software validation,
security engineering and infrastructure
automation into a modular framework.

## 2. Objectives Achieved

The project achieved the following objectives:

- Implementation of secure remote communication.
- Development of a modular assessment engine.
- Implementation of 20 security controls.
- Development of 10 automated remediation playbooks.
- Integration of controlled remediation workflows.
- Implementation of automated software validation.
- Generation of JSON and HTML security reports.
- Implementation of SHA-256 integrity verification.
- Experimental evaluation in a controlled laboratory.
- Development of technical and operational documentation.

## 3. Quantitative Results

| Metric | Observed result |
|--------|-----------------|
| Security controls implemented | 20 |
| Security categories | 6 |
| Automated remediations | 10 |
| Initial compliant controls | 13 |
| Final compliant controls | 20 |
| Initial compliance | 65% |
| Final compliance | 100% |
| Compliance improvement | 35 percentage points |
| Final assessment coverage | 100% |
| Final assessment errors | 0 |
| Automated software tests passed | 471 |
| Statement coverage | 100% |
| Branch coverage | 99.22% |
| Combined code coverage | 99.82% |
| Measured performance executions | 30 |
| Mean assessment and reporting duration | 2.3884 seconds |
| Median execution duration | 2.3515 seconds |
| Minimum execution duration | 2.2295 seconds |
| Maximum execution duration | 3.2511 seconds |
| 95th percentile execution duration | 2.5790 seconds |

These results correspond to the reference
laboratory and the validated functional release.

They must not be generalized to untested
infrastructure or production environments.

## 4. Security Improvements

The initial assessment identified seven
non-compliant security controls.

The remediation activities addressed:

- SSH root authentication restrictions.
- SSH password authentication restrictions.
- SSH authentication attempt limits.
- Password quality configuration.
- Default password expiration policy.
- Host firewall activation.
- System auditing service configuration.

The final assessment confirmed that all
20 implemented controls satisfied their
defined acceptance criteria.

This represents an improvement of 35
percentage points in catalog compliance.

## 5. Technical Contributions

The principal technical contributions are:

- Separation of assessment and remediation logic.
- Declarative security controls using YAML.
- Secure SSH communication using Paramiko.
- Controlled remediation using Ansible.
- Automated validation using Pytest.
- Structured evidence generation using JSON.
- Human-readable reporting using Jinja2.
- Explicit distinction between PASS, FAIL and ERROR.
- Post-remediation verification.
- Version-controlled security automation.

The modular architecture provides a foundation
for future extensions without requiring a
complete redesign of the framework.

## 6. Technical Limitations

### 6.1 Operating System Compatibility

The framework was validated using Ubuntu
Server 26.04.1 LTS.

Compatibility with other Linux distributions
and operating system versions has not been
comprehensively established.

### 6.2 Infrastructure Scale

The reference environment consists of two
virtual machines:

- One Controller.
- One Target.

Concurrent assessment of multiple targets,
large-scale orchestration and enterprise
performance have not been validated.

### 6.3 Security Control Coverage

The implemented catalog contains 20 controls.

It does not cover every operating system
security configuration, vulnerability,
attack technique or regulatory requirement.

Full catalog compliance does not establish
complete system security or formal certification.

A comprehensive mapping against a specific
CIS Benchmark version remains future work.

### 6.4 Automated Remediation Coverage

Ten of the twenty controls have registered
automated remediation playbooks.

Remaining controls require manual intervention
or future remediation development.

### 6.5 Configuration Dependencies

Some controls depend on Ubuntu-specific
services, utilities and configuration files.

The firewall remediation contains network
parameters specific to the reference laboratory.

These parameters must be reviewed before
deployment in another environment.

### 6.6 Assessment Depth

Individual controls evaluate defined
configuration properties.

For example:

- SSH checks primarily evaluate global configuration.
- Firewall assessment verifies activation.
- Audit assessment verifies service availability.
- AppArmor assessment verifies activation.
- Security update assessment depends on local APT metadata.
- Password expiration assessment evaluates default policy.

These checks do not constitute exhaustive
verification of every associated security mechanism.

### 6.7 Remediation Safety

Ansible CHECK mode cannot simulate every
possible configuration change.

Some operations require administrative
credentials and explicit operator authorization.

Automatic recovery is not universally
implemented across all remediation playbooks.

Complete snapshot restoration has not been
independently validated.

### 6.8 Execution Reliability

SSH communication depends on network
availability, trusted host keys and
valid authentication credentials.

Ansible execution does not currently have
a framework-level execution timeout.

Unexpected failures may require manual
investigation and recovery.

Cross-control regression detection and
intermediate error handling can be strengthened.

### 6.9 Evidence Integrity

SHA-256 checksums allow detection of
report content modifications when compared
against a trusted reference digest.

They do not provide digital signatures,
non-repudiation or protection against
simultaneous replacement of a report
and its checksum.

Evidence is stored locally by default.

### 6.10 Software Validation

The automated regression suite achieved
100 percent statement coverage and
99.82 percent combined coverage.

These metrics apply to the measured
Python framework modules.

They do not establish the absence of
software defects or exhaustive coverage
of external tools and shell helpers.

### 6.11 Operational Limitations

The framework does not currently implement:

- A graphical management interface.
- Centralized evidence storage.
- Continuous monitoring.
- Automated assessment scheduling.
- Enterprise role-based access control.
- Integration with external SIEM platforms.
- Automatic vulnerability intelligence ingestion.

These capabilities are outside the
current implementation scope.

## 7. Experimental Limitations

The experimental results were obtained
in a controlled virtualized environment.

Performance measurements may be influenced
by host resource availability, virtualization,
network conditions and operating system activity.

Thirty measured executions were used to
characterize assessment performance.

The results do not establish enterprise
performance or statistically representative
security detection rates across Linux systems.

Only experiments supported by execution
evidence should be reported as validated.

Additional planned experiments that were
not executed are excluded from empirical claims.

## 8. Future Work

Recommended extensions include:

1. Expand the security control catalog.
2. Implement additional remediation playbooks.
3. Support multiple Linux distributions.
4. Introduce concurrent target assessment.
5. Implement centralized evidence management.
6. Introduce digital signatures for reports.
7. Integrate continuous security monitoring.
8. Develop automated regression pipelines.
9. Improve rollback and recovery mechanisms.
10. Introduce execution timeout management.
11. Establish formal security benchmark mappings.
12. Explore AI-assisted security analysis.
13. Integrate Zero Trust security principles.
14. Develop enterprise deployment capabilities.

These items are proposed future improvements
and are not implemented features of v0.6.0.

## 9. Project Conclusions

The development of LSVF demonstrated the
feasibility of integrating automated security
assessment, configuration remediation and
software validation into a modular Linux
security framework.

The observed improvement from 65 percent
to 100 percent catalog compliance demonstrates
the ability of the implemented solution to
identify and address the configuration
deviations present in the reference environment.

The integration of automated regression
testing strengthens confidence in the
framework implementation and provides
a foundation for future maintenance.

Structured reports improve traceability
by preserving assessment results,
execution metadata and remediation outcomes.

The project also demonstrates the importance
of separating configuration compliance,
software correctness and operational security.

Although the framework does not replace
comprehensive vulnerability management or
enterprise security platforms, it provides
a functional foundation for repeatable
Linux security configuration validation.

The project is considered complete within
its revised academic and technical scope.

## 10. Final Scope Statement

The revised project scope includes:

- Functional framework implementation.
- Security assessment and remediation.
- Automated software validation.
- Reporting and evidence generation.
- Completed experimental activities.
- Architecture documentation.
- Installation documentation.
- User and operational documentation.
- Conclusions and limitations.
- Repository documentation and release closure.

Separate control reference and experimental
results manuals were removed from the final
documentation scope by project decision.

Existing source code, control definitions,
test suites and experimental evidence remain
the authoritative technical references.

Project completion does not imply that
all proposed future improvements or
unexecuted experiments have been validated.

