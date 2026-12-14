# LSVF Standard Operating Procedures

## 1. Purpose

Define repeatable procedures for operating LSVF
while minimizing unauthorized changes, operational
disruption and evidence loss.

## 2. Operator Responsibilities

The operator is responsible for:

- Confirming authorization and assessment scope.
- Verifying the identity of the target system.
- Reviewing proposed configuration changes.
- Preserving administrative access.
- Protecting generated evidence.
- Investigating errors and unexpected results.
- Documenting deviations and recovery actions.

## 3. SOP-001: Security Assessment

### Preconditions

- Controller and Target are operational.
- Python virtual environment is active.
- SSH agent contains the required target key.
- Target host key is trusted.
- Assessment helpers are deployed.
- Sufficient storage is available.

### Execution

```bash
hostname
whoami

ssh -o BatchMode=yes target hostname

python main.py assess \
    --target target \
    --report all
```

### Acceptance Criteria

- All expected controls are present.
- Assessment coverage is 100 percent.
- No unexpected ERROR results occur.
- Reports are generated successfully.
- Report integrity verification passes.

FAIL results must be documented as identified
security policy deviations.

## 4. SOP-002: Remediation Planning

Review the initial assessment report.

Identify failed controls with supported
automated remediation.

Review the corresponding playbooks and
their operational risks.

Execute:

```bash
python main.py remediate \
    --target target \
    --check \
    --report all
```

Review CHECK results before authorizing APPLY.

Do not proceed when the assessment contains
unresolved errors or the target identity is uncertain.

## 5. SOP-003: Authorized Remediation

### Preconditions

- Approved change scope.
- Reviewed remediation playbooks.
- Available administrative console.
- Verified SSH public-key authentication.
- Authenticated sudo access.
- Available backups or recovery snapshot.

Execute the approved remediation scope:

```bash
python main.py remediate \
    --target target \
    --control LSVF-005 \
    --apply \
    --report all
```

The control ID above is an example.

Replace it with the approved control selection.

### Postconditions

- Selected controls satisfy their expected values.
- SSH communication remains available.
- No unexpected evaluation errors occur.
- Other controls are reviewed for regressions.
- Remediation evidence is preserved.

## 6. SOP-004: Post-Remediation Validation

Execute an independent full assessment:

```bash
python main.py assess \
    --target target \
    --report all
```

Compare the initial and final reports.

Review:

- PASS, FAIL and ERROR counts.
- Assessment coverage.
- Compliance delta.
- Individual control transitions.
- Remaining security deviations.
- Unexpected regressions.

Do not rely exclusively on the Ansible exit code.

## 7. SOP-005: Evidence Preservation

Preserve the following artifacts:

- Assessment reports.
- Remediation reports.
- SHA-256 checksum files.
- Relevant execution logs.
- Experiment identifiers.
- Framework version and Git commit.
- Execution timestamps.
- Incident and recovery records.

Apply restrictive local permissions.

```bash
umask 077
```

Do not include private SSH keys, administrative
passwords or unrelated sensitive information
in evidence packages.

Reports and evidence are excluded from the
source repository by default.

## 8. SOP-006: Incident Handling

If unexpected behavior occurs:

1. Stop further remediation.
2. Record the current execution state.
3. Verify Controller and Target identities.
4. Preserve relevant logs and reports.
5. Determine the affected configuration.
6. Evaluate available recovery options.
7. Restore the expected state when authorized.
8. Execute a complete security reassessment.
9. Document the incident and recovery outcome.

An operational error must be distinguished
from a framework software defect.

Do not classify an interrupted or invalid
experiment as a successful validation.

## 9. SOP-007: SSH Connectivity Recovery

If SSH connectivity is lost:

- Do not repeatedly apply configuration changes.
- Access Target through the VirtualBox console.
- Verify the SSH service and socket.
- Review the effective SSH configuration.
- Review firewall rules.
- Identify the most recent authorized change.

Diagnostic commands on Target:

```bash
hostname
ip -br address
systemctl status ssh
sudo /usr/sbin/sshd -t
sudo /usr/sbin/sshd -T
sudo ufw status verbose
```

Use approved configuration backups or
the documented recovery procedure when required.

Do not disable host-key verification to
bypass connection problems.

After recovery, verify a fresh SSH connection
from Controller and execute a full assessment.

## 10. SOP-008: Snapshot-Based Recovery

A VirtualBox snapshot may provide a recovery
option when configuration restoration is insufficient.

Before restoring a snapshot:

- Obtain authorization.
- Preserve evidence outside the affected VM.
- Identify the correct snapshot.
- Evaluate the loss of subsequent changes.
- Follow the hypervisor recovery procedure.

After restoration:

- Verify operating system availability.
- Verify network configuration.
- Verify SSH authentication.
- Verify deployed assessment helpers.
- Execute a complete security assessment.

Snapshot restoration must not be considered
validated solely because a snapshot exists.

## 11. SOP-009: Periodic Validation

A proposed operational schedule is:

| Activity | Suggested frequency |
|----------|---------------------|
| Security assessment | Daily |
| Report integrity verification | After generation |
| Package metadata refresh | Before update assessment |
| Configuration review | After authorized changes |
| Regression testing | After framework changes |
| Recovery procedure review | Quarterly |

These frequencies are recommendations.

They are not an implemented automated scheduler.

## 12. SOP-010: Operational Change Control

Every authorized configuration change should
record:

- Change identifier.
- Operator.
- Target system.
- Date and time.
- Affected controls.
- Initial security state.
- Approved remediation scope.
- Recovery plan.
- Execution result.
- Final security state.

Framework source changes must be tracked
through Git and validated before release.

## 13. Operational Acceptance Criteria

An operational session can be closed when:

- The requested scope has been evaluated.
- Results have been reviewed.
- Unexpected errors have been investigated.
- Authorized changes have been validated.
- Evidence has been preserved.
- Remaining deviations have been documented.
- The target remains operational.
