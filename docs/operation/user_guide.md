# LSVF User Guide

## 1. Introduction

The Linux Security Validation Framework (LSVF)
provides automated security assessment, controlled
remediation and evidence generation for Linux systems.

Reference version: v0.6.0.

## 2. Supported Operations

LSVF provides the following operational capabilities:

- Remote security assessment through SSH.
- Evaluation of 20 security controls.
- Automated remediation of 10 supported controls.
- Remediation preview through CHECK mode.
- Explicit remediation execution through APPLY mode.
- Post-remediation security assessment.
- JSON and HTML report generation.
- SHA-256 report integrity verification.

## 3. Session Initialization

Execute all framework commands from Controller
using the lsvf account.

```bash
cd ~/LSVF
source .venv/bin/activate
eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519
umask 077
set -o pipefail
```

Verify the execution environment:

```bash
hostname
whoami
which python
ssh -o BatchMode=yes target hostname
```

Expected results:

- Local hostname: controller.
- Local username: lsvf.
- Python executable: LSVF virtual environment.
- Remote hostname: target.

Do not execute the framework from an unrestricted
local root session.

## 4. Command-Line Interface

Display general help:

```bash
python main.py --help
```

Display assessment help:

```bash
python main.py assess --help
```

Display remediation help:

```bash
python main.py remediate --help
```

## 5. Assessment Arguments

| Argument | Required | Description |
|----------|----------|-------------|
| assess | Yes | Execute security assessment |
| --target | Yes | Target inventory identifier |
| --controls | No | YAML catalog file or directory |
| --report | No | Report output format |

The default control catalog is controls/.

The default report format is none.

## 6. Full Security Assessment

```bash
python main.py assess --target target
```

This command evaluates the complete default
security control catalog.

Assessment does not intentionally modify the
target security configuration.

## 7. Category-Specific Assessment

Evaluate SSH controls:

```bash
python main.py assess \
    --target target \
    --controls controls/ssh.yaml
```

Evaluate authentication controls:

```bash
python main.py assess \
    --target target \
    --controls controls/authentication.yaml
```

Available catalog files:

| File | Controls |
|------|----------|
| ssh.yaml | 3 |
| authentication.yaml | 4 |
| filesystem.yaml | 3 |
| network.yaml | 4 |
| audit.yaml | 2 |
| system.yaml | 4 |

A category-specific assessment does not represent
the compliance level of the complete catalog.

## 8. Assessment Result Interpretation

| Status | Meaning |
|--------|---------|
| PASS | Observed value satisfies the control |
| FAIL | Observed value violates the control |
| ERROR | Control could not be evaluated reliably |

ERROR must not be interpreted as PASS or FAIL.

Investigate evaluation errors before applying
automated remediation.

## 9. Assessment Metrics

Compliance:

    PASS / (PASS + FAIL) * 100

Assessment coverage:

    (PASS + FAIL) / Total controls * 100

Compliance excludes controls with ERROR status.

Consequently, compliance must always be interpreted
together with assessment coverage.

Example:

- PASS: 13
- FAIL: 7
- ERROR: 0
- Total: 20
- Compliance: 65 percent
- Assessment coverage: 100 percent

A high compliance percentage with incomplete
assessment coverage does not establish complete
security policy compliance.

## 10. Severity Classification

The catalog supports:

- Low.
- Medium.
- High.
- Critical.

Severity represents the assigned importance of
a security control.

Severity is not equivalent to a CVSS score
or a quantified probability of exploitation.

## 11. Report Generation

Supported report formats:

| Value | Description |
|-------|-------------|
| none | Terminal output only |
| json | Machine-readable report |
| html | Human-readable report |
| all | JSON and HTML reports |

Generate both report formats:

```bash
python main.py assess \
    --target target \
    --report all
```

Reports are stored under:

```text
reports/
    assessment/
        json/
        html/
    remediation/
        json/
        html/
```

Each report has an associated SHA-256 checksum file.

Reports include execution metadata, security metrics
and individual control results.

Remediation reports additionally contain before
and after assessment results and control transitions.

## 12. Report Integrity Verification

Change to the directory containing the report
and its corresponding checksum file.

```bash
cd ~/LSVF/reports/assessment/json

sha256sum -c REPORT_FILENAME.json.sha256
```

Replace REPORT_FILENAME with the generated filename.

Expected result:

```text
REPORT_FILENAME.json: OK
```

A failed verification indicates that the report
or checksum no longer matches the expected digest.

SHA-256 checksums provide integrity verification,
not cryptographic proof of authorship.

## 13. Remediation Arguments

| Argument | Required | Description |
|----------|----------|-------------|
| remediate | Yes | Execute remediation workflow |
| --target | Yes | Target inventory identifier |
| --check | Conditional | Preview eligible remediation |
| --apply | Conditional | Apply eligible remediation |
| --control | No | Select a supported control ID |
| --report | No | Report output format |

Exactly one execution mode must be selected.

CHECK and APPLY are mutually exclusive.

The --control argument can be repeated.

## 14. Remediation CHECK Mode

Preview all eligible failed controls:

```bash
python main.py remediate \
    --target target \
    --check \
    --report all
```

Preview a specific control:

```bash
python main.py remediate \
    --target target \
    --control LSVF-005 \
    --check \
    --report all
```

CHECK mode uses Ansible check mode.

Some tasks are intentionally skipped because
their effects cannot be safely simulated.

A successful CHECK operation does not guarantee
that the corresponding APPLY operation will succeed.

## 15. Remediation APPLY Mode

APPLY mode modifies the target configuration.

Before execution:

- Obtain authorization.
- Review the initial assessment.
- Review the relevant playbooks.
- Verify administrative console access.
- Create appropriate backups or snapshots.
- Verify SSH connectivity.

Apply a selected remediation:

```bash
python main.py remediate \
    --target target \
    --control LSVF-005 \
    --apply \
    --report all
```

Apply multiple selected remediations:

```bash
python main.py remediate \
    --target target \
    --control LSVF-005 \
    --control LSVF-017 \
    --apply \
    --report all
```

Apply all eligible failed controls:

```bash
python main.py remediate \
    --target target \
    --apply \
    --report all
```

The final command has a broader operational impact
and requires review of all eligible remediations.

Administrative credentials are requested
interactively when required by Ansible.

Do not store administrative passwords in commands,
inventory files or report artifacts.

## 16. Remediation Selection

The remediation orchestrator selects controls that:

- Have FAIL status.
- Have a registered remediation.
- Match explicitly requested control IDs, if provided.

Controls that already have PASS status are not
selected for remediation.

Remediation execution is ordered by risk:

1. Low.
2. Medium.
3. High.

Controls with the same risk are ordered by ID.

An initial assessment containing ERROR results
prevents normal remediation execution.

## 17. Supported Automated Remediations

| Control | Remediation risk |
|---------|------------------|
| LSVF-001 | High |
| LSVF-002 | High |
| LSVF-003 | Medium |
| LSVF-004 | Medium |
| LSVF-005 | Low |
| LSVF-006 | Low |
| LSVF-008 | Low |
| LSVF-011 | High |
| LSVF-014 | Medium |
| LSVF-017 | Low |

The remaining controls support assessment but
do not have automated remediation in v0.6.0.

Control severity and remediation execution risk
are separate classifications.

## 18. Remediation Result Interpretation

| Status | Meaning |
|--------|---------|
| CHECK_PASSED | Ansible check execution succeeded |
| CHECK_FAILED | Ansible check execution failed |
| REMEDIATED | APPLY succeeded and control passed reassessment |
| REMEDIATION_FAILED | Execution or postcondition failed |
| ERROR | Unexpected execution or evaluation error |
| NOT_EVALUATED | Post-remediation control status unavailable |

CHECK_PASSED does not mean the security deviation
has been corrected.

A successful Ansible execution alone is insufficient
to establish remediation effectiveness.

The framework performs post-remediation assessment
to validate the selected control.

## 19. Remediation Metrics

The remediation report provides:

- Initial compliance.
- Final compliance.
- Compliance delta.
- Attempted remediations.
- Successfully remediated controls.
- Remediation effectiveness.
- Execution duration.
- Aborted execution status.

Remediation effectiveness:

    Remediated controls / Attempted controls * 100

Effectiveness is not applicable to CHECK mode
or execution without eligible controls.

Compliance delta is expressed in percentage points.

Example:

- Initial compliance: 65 percent.
- Final compliance: 100 percent.
- Compliance delta: 35 percentage points.
- Attempted remediations: 7.
- Successful remediations: 7.
- Effectiveness: 100 percent.

## 20. Exit Codes

| Code | Interpretation |
|------|----------------|
| 0 | Successful operation with no remaining FAIL or ERROR |
| 1 | One or more evaluated controls remain non-compliant |
| 2 | Evaluation error, aborted operation or invalid arguments |
| 130 | Interrupted remediation execution |

CHECK mode may return exit code 1 even when
the Ansible check operation succeeds.

This occurs because CHECK does not correct the
existing security deviation.

When using pipelines, enable pipefail:

```bash
set -o pipefail

python main.py assess \
    --target target \
    --report all | tee assessment.txt

echo "Exit code: $?"
```

## 21. Idempotent Operation

After successful remediation, repeat the
assessment to confirm the expected state.

```bash
python main.py assess --target target

python main.py remediate \
    --target target \
    --check \
    --report all
```

If all controls pass, no remediation should
be selected.

An empty remediation selection is a valid
operational result.

It does not independently prove that every
individual Ansible playbook is idempotent.

## 22. Automated Framework Validation

Run the regression suite:

```bash
python -m pytest
```

Run validation with coverage:

```bash
python -m pytest \
    --cov=core \
    --cov=main \
    --cov-branch \
    --cov-report=term-missing \
    --cov-fail-under=99
```

Reference release:

- 471 passing tests.
- 100 percent statement coverage.
- 99.82 percent combined coverage.

Software test coverage and security assessment
coverage are different metrics.

## 23. Operational Restrictions

LSVF v0.6.0 was validated in a controlled
two-VM Ubuntu Server laboratory.

The reference implementation is not a complete
vulnerability scanner, SIEM or enterprise
configuration management platform.

A compliance result of 100 percent applies
only to the evaluated control catalog.

It does not guarantee the absence of
vulnerabilities or security incidents.
