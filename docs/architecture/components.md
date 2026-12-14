# LSVF Software Components

## 1. Component Inventory

| Module | Responsibility |
|--------|----------------|
| main.py | Command-line entry point |
| core/connection.py | SSH connection management |
| core/executor.py | Remote command execution |
| core/assessment.py | Security control evaluation |
| core/orchestrator.py | Assessment orchestration |
| core/remediation.py | Remediation catalog and Ansible execution |
| core/remediation_orchestrator.py | Remediation workflow coordination |
| core/remediation_cli.py | Remediation command-line interface |
| core/reporting.py | Report generation and integrity verification |
| core/reporting_cli.py | Reporting command-line integration |

## 2. SSH Connection

Module: core/connection.py

Responsibilities:

- Establish authenticated SSH connections.
- Verify trusted host keys.
- Manage connection lifecycle.
- Expose connection status.
- Release connection resources.

Primary class: SSHConnection.

## 3. Remote Executor

Module: core/executor.py

Responsibilities:

- Execute commands on remote Linux systems.
- Capture standard output and standard error.
- Retrieve command exit codes.
- Measure execution duration.
- Handle execution timeouts.

Primary classes:

- RemoteExecutor
- CommandResult

## 4. Assessment Engine

Module: core/assessment.py

Responsibilities:

- Load YAML control definitions.
- Validate control catalog structure.
- Reject duplicate control identifiers.
- Execute assessment commands.
- Compare actual and expected values.
- Classify control results.

Supported comparison operators:

- equals
- not_equals
- contains
- not_contains
- regex
- greater_equal
- less_equal

Primary classes:

- AssessmentEngine
- AssessmentResult

## 5. Assessment Orchestrator

Module: core/orchestrator.py

Responsibilities:

- Load the target inventory.
- Select the requested target.
- Establish SSH communication.
- Initialize the remote executor.
- Coordinate security assessment.
- Return structured control results.

Primary class: Orchestrator.

## 6. Remediation Engine

Module: core/remediation.py

Responsibilities:

- Load the remediation catalog.
- Validate remediation definitions.
- Restrict playbook execution to approved paths.
- Identify failed controls with available remediation.
- Validate target configuration.
- Execute Ansible playbooks.

Primary classes:

- RemediationDefinition
- RemediationEngine
- AnsibleExecutor
- RemediationExecutionResult
- RemediationOutcome

## 7. Remediation Orchestrator

Module: core/remediation_orchestrator.py

Responsibilities:

- Perform the initial security assessment.
- Select eligible failed controls.
- Order remediation by risk level.
- Execute CHECK or APPLY operations.
- Reassess the target following APPLY operations.
- Record remediation outcomes.
- Calculate remediation effectiveness.
- Abort on detected execution failures.

Primary classes:

- RemediationOrchestrator
- RemediationSummary

## 8. Reporting Engine

Module: core/reporting.py

Responsibilities:

- Calculate compliance metrics.
- Calculate assessment coverage.
- Group results by category and severity.
- Generate assessment and remediation reports.
- Identify control state transitions.
- Generate JSON and HTML artifacts.
- Generate and verify SHA-256 checksums.
- Apply restricted filesystem permissions.
- Publish report files using atomic file operations.

Primary class: ReportingEngine.

## 9. Configuration Components

| Path | Purpose |
|------|---------|
| config/inventory.yaml | Assessment target inventory |
| config/ansible_inventory.yaml | Ansible target inventory |
| config/remediation_catalog.yaml | Control-to-playbook mapping |
| config/sudoers/ | Restricted assessment privileges |
| controls/ | Declarative security control catalog |
| checks/ | Target-side assessment helper scripts |
| playbooks/ | Automated remediation procedures |
| templates/ | HTML reporting templates |

## 10. Validation Components

The automated test suite is located under tests/.

Unit tests validate individual software components.

Integration tests validate interactions between
framework components and command-line workflows.

Laboratory experiments complement automated tests
by evaluating selected behaviors on a Linux target.

Automated code coverage does not represent exhaustive
coverage of Linux configuration states or target-side
helper script behavior.

