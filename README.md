# Linux Security Validation Framework (LSVF)

![Version](https://img.shields.io/badge/version-0.6.0-blue)
![Python](https://img.shields.io/badge/Python-3.14-blue)
![Platform](https://img.shields.io/badge/platform-Linux-orange)
![Tests](https://img.shields.io/badge/tests-471%20passed-brightgreen)
![Coverage](https://img.shields.io/badge/coverage-99.82%25-brightgreen)
![Controls](https://img.shields.io/badge/security%20controls-20-blue)
![Remediations](https://img.shields.io/badge/remediations-10-blue)

## Overview

The Linux Security Validation Framework (LSVF)
is a Python-based cybersecurity framework
designed to automate security configuration
assessment, controlled remediation and
technical evidence generation in Linux systems.

LSVF integrates security engineering,
software validation and infrastructure
automation into a modular solution.

The framework was developed as a cybersecurity
master's degree intervention project.

## Key Features

- Secure remote assessment using SSH.
- Declarative YAML security control definitions.
- Twenty security controls across six categories.
- Ten automated remediation playbooks.
- Controlled CHECK and APPLY execution modes.
- Post-remediation security validation.
- Automated regression testing.
- JSON and HTML report generation.
- SHA-256 report integrity verification.
- Modular and extensible architecture.

## Technology Stack

| Technology | Purpose |
|------------|---------|
| Python | Framework implementation |
| Paramiko | Secure SSH communication |
| Ansible | Configuration remediation |
| Pytest | Automated software validation |
| Coverage.py | Code coverage measurement |
| PyYAML | Security control definitions |
| Jinja2 | HTML report generation |
| Rich | Command-line interface |
| Git | Source version control |
| VirtualBox | Reference laboratory |

## Architecture

```mermaid
flowchart TD
    A[Operator] --> B[LSVF CLI]
    B --> C[Assessment Orchestrator]
    B --> D[Remediation Orchestrator]
    E[YAML Security Catalog] --> C
    C --> F[SSH Connection]
    F --> G[Remote Executor]
    G --> H[Linux Target]
    D --> I[Ansible Executor]
    I --> H
    D --> C
    C --> J[Reporting Engine]
    D --> J
    J --> K[JSON Reports]
    J --> L[HTML Reports]
    J --> M[SHA-256 Checksums]
```

## Security Control Catalog

| Category | Controls | Automated remediations |
|----------|---------:|-----------------------:|
| SSH | 3 | 3 |
| Authentication | 4 | 2 |
| Filesystem | 3 | 2 |
| Network | 4 | 1 |
| Audit | 2 | 1 |
| System | 4 | 1 |
| Total | 20 | 10 |

## Security Assessment Results

The following results were observed in
the reference laboratory.

| Metric | Initial | Final |
|--------|--------:|------:|
| Evaluated controls | 20 | 20 |
| Compliant controls | 13 | 20 |
| Non-compliant controls | 7 | 0 |
| Assessment errors | 0 | 0 |
| Compliance | 65% | 100% |
| Assessment coverage | 100% | 100% |

Observed compliance improvement:
35 percentage points.

## Software Validation Results

| Metric | Result |
|--------|-------:|
| Automated tests passed | 471 |
| Statement coverage | 100% |
| Branch coverage | 99.22% |
| Combined coverage | 99.82% |

Coverage applies to the measured Python
framework modules.

## Performance Results

Thirty measured full assessment executions,
including JSON and HTML report generation,
were completed in the reference laboratory.

| Metric | Duration |
|--------|---------:|
| Mean | 2.3884 s |
| Median | 2.3515 s |
| Minimum | 2.2295 s |
| Maximum | 3.2511 s |
| 95th percentile | 2.5790 s |

These results are environment-specific
and do not establish enterprise scalability.

## Reference Environment

| Component | Configuration |
|-----------|---------------|
| Operating system | Ubuntu Server 26.04.1 LTS |
| Python | 3.14.4 |
| Hypervisor | Oracle VirtualBox |
| Controller | 192.168.56.10 |
| Target | 192.168.56.20 |
| Communication | SSH / TCP 22 |
| Authentication | ED25519 public key |

## Repository Structure

```text
LSVF/
├── checks/
├── config/
├── controls/
├── core/
├── docs/
├── playbooks/
├── templates/
├── tests/
├── ansible.cfg
├── main.py
├── pytest.ini
├── requirements.txt
└── README.md
```

Reports, evidence, logs and the Python virtual
environment are maintained locally and excluded
from source control.

## Installation

Authorized access to the private repository
is required.

```bash
git clone git@github.com:sehernanx/LSVF.git
cd LSVF

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -r requirements.txt
python -m pip check
```

The complete installation also requires
SSH configuration, assessment helper deployment,
restricted sudo permissions and inventory setup.

See the installation guide before execution.

## Quick Start

Initialize the environment:

```bash
cd ~/LSVF
source .venv/bin/activate

eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519

umask 077
set -o pipefail
```

Verify connectivity:

```bash
ssh -o BatchMode=yes target hostname
ansible target -m ping
```

## Security Assessment

Execute the complete assessment:

```bash
python main.py assess --target target
```

Generate JSON and HTML reports:

```bash
python main.py assess \
    --target target \
    --report all
```

Evaluate a specific category:

```bash
python main.py assess \
    --target target \
    --controls controls/ssh.yaml
```

## Automated Remediation

Preview eligible remediations:

```bash
python main.py remediate \
    --target target \
    --check \
    --report all
```

Apply an authorized remediation:

```bash
python main.py remediate \
    --target target \
    --control LSVF-005 \
    --apply \
    --report all
```

APPLY modifies the target configuration.

Review the playbooks, obtain authorization,
preserve administrative access and prepare
appropriate recovery options before execution.

## Result Interpretation

| Status | Meaning |
|--------|---------|
| PASS | Control satisfies the acceptance criteria |
| FAIL | Control violates the acceptance criteria |
| ERROR | Control could not be evaluated reliably |

Compliance and assessment coverage must
be interpreted together.

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Successful operation without remaining FAIL or ERROR |
| 1 | Remaining security policy deviations |
| 2 | Evaluation error, aborted operation or invalid arguments |
| 130 | Interrupted remediation execution |

## Automated Testing

```bash
python -m pytest
```

Execute the regression suite with coverage:

```bash
python -m pytest \
    --cov=core \
    --cov=main \
    --cov-branch \
    --cov-report=term-missing \
    --cov-fail-under=99
```

Integration tests require the configured
reference target to be available.

## Reporting

LSVF supports:

- Terminal output.
- JSON reports.
- HTML reports.
- SHA-256 checksum files.
- Before-and-after remediation comparisons.
- Individual security control transitions.
- Compliance and coverage metrics.

Generated reports are stored under reports/.

## Documentation

- [Technical documentation](docs/)
- [Installation and configuration](docs/installation/installation.md)
- [User guide](docs/operation/user_guide.md)
- [Standard operating procedures](docs/operation/operational_procedures.md)
- [Conclusions and limitations](docs/results/conclusions_and_limitations.md)

## Security Considerations

- SSH host-key verification remains enabled.
- Private SSH keys must not be committed.
- Administrative credentials are requested interactively.
- Assessment privileges are restricted.
- Remediation requires explicit authorization.
- Generated reports use restrictive file permissions.
- Recovery options must be reviewed before changes.

LSVF must only be used against systems for
which the operator has explicit authorization.

## Limitations

LSVF is a functional academic security
validation framework.

It is not a complete vulnerability scanner,
SIEM or enterprise configuration management
platform.

A 100 percent compliance result applies
only to the implemented security catalog.

Compatibility with other distributions,
large-scale infrastructure and production
environments requires additional validation.

## Project Status

Academic implementation: completed within
the revised project scope.

Validated functional release: v0.6.0.

The project includes functional implementation,
automated testing, experimental evidence
and technical documentation.

Future development may expand the control
catalog, platform compatibility, orchestration,
reporting and recovery capabilities.

## Author

Sergio Ernesto Hernandez Anaya

Electronics and Communications Engineer

Master's Degree in Cybersecurity

Universidad Autonoma de Guadalajara

## Disclaimer

This project was developed for academic,
research and authorized security validation
purposes.

The operator is responsible for reviewing
security policies, configuration changes
and deployment suitability before use.

