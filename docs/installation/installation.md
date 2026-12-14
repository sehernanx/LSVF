# LSVF Installation and Configuration Guide

## 1. Purpose

This document describes the installation and
configuration procedure for the Linux Security
Validation Framework (LSVF).

Reference framework version: v0.6.0.

The procedure is based on the validated two-VM
laboratory environment. A complete clean-room
reinstallation has not been independently tested.

## 2. Reference Environment

| Resource | Controller | Target |
|----------|------------|--------|
| Operating system | Ubuntu Server 26.04.1 LTS | Ubuntu Server 26.04.1 LTS |
| Virtual CPUs | 2 | 2 |
| Observed RAM | 3.3 GiB | 1.6 GiB |
| Virtual disk | 10 GB | 10 GB |
| Python | 3.14.4 | 3.14.4 |
| Username | lsvf | lsvf |
| Hostname | controller | target |
| Host-only IP | 192.168.56.10 | 192.168.56.20 |

These values describe the validated environment,
not experimentally established minimum requirements.

## 3. Virtual Machine Preparation

Create two Ubuntu Server virtual machines using
Oracle VirtualBox.

Configure each virtual machine with:

- Adapter 1: NAT.
- Adapter 2: Host-only network.
- Dynamically allocated virtual disk.
- Command-line operating environment.
- A local administrative user named lsvf.

Keep access to the VirtualBox console available
during network and SSH configuration.

## 4. Network Configuration

The reference environment uses:

- enp0s3 for NAT connectivity.
- enp0s8 for host-only communication.
- Network prefix: 192.168.56.0/24.

Verify interface names before applying configuration:

```bash
ip -br address
ip route
```

Create a separate Netplan configuration file:

/etc/netplan/01-host-only.yaml

Controller configuration:

```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      dhcp6: false
      addresses:
        - 192.168.56.10/24
```

Target configuration:

```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      dhcp4: false
      dhcp6: false
      addresses:
        - 192.168.56.20/24
```

Preserve the existing NAT configuration.

From the corresponding VM console:

```bash
sudo chmod 600 /etc/netplan/01-host-only.yaml
sudo netplan generate
sudo netplan try
```

Confirm the configuration only after verifying
connectivity.

From Controller:

```bash
ping -c 3 192.168.56.20
```

## 5. Controller Dependencies

Run the following commands on Controller:

```bash
sudo apt update

sudo apt install -y \
    python3 \
    python3-pip \
    python3-venv \
    git \
    openssh-client \
    openssh-server \
    curl \
    vim \
    iputils-ping
```

Verify Python availability:

```bash
python3 --version
```

The validated Python version is 3.14.4.

## 6. Target Dependencies

Run the following commands on Target:

```bash
sudo apt update

sudo apt install -y \
    python3 \
    python3-apt \
    openssh-server \
    iproute2 \
    iputils-ping \
    sudo
```

Verify the SSH service:

```bash
sudo systemctl enable --now ssh
systemctl is-active ssh
```

The initial target does not need to satisfy all
security controls before assessment.

Packages such as auditd, ufw and libpam-pwquality
can be installed by the corresponding remediation
playbooks when required.

## 7. SSH Key Configuration

Run the following commands on Controller.

If a dedicated target key does not already exist,
generate an ED25519 key:

```bash
ssh-keygen -t ed25519 \
    -f ~/.ssh/id_ed25519 \
    -C "lsvf-controller"
```

Do not overwrite an existing private key.

Start the SSH agent and load the key:

```bash
eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519
```

Verify the Target host-key fingerprint using its
trusted local console:

```bash
sudo ssh-keygen -lf \
    /etc/ssh/ssh_host_ed25519_key.pub
```

Compare this fingerprint with the one presented
during the initial SSH connection.

Install the Controller public key:

```bash
ssh-copy-id \
    -i ~/.ssh/id_ed25519.pub \
    lsvf@192.168.56.20
```

Configure the following entry in ~/.ssh/config:

```text
Host target
    HostName 192.168.56.20
    User lsvf
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

Preserve any existing SSH configuration entries.

```bash
chmod 700 ~/.ssh
chmod 600 ~/.ssh/config
chmod 600 ~/.ssh/id_ed25519
```

Verify the connection using the actual IP address
to ensure the trusted host key is available for
Paramiko:

```bash
ssh -o BatchMode=yes \
    lsvf@192.168.56.20 hostname

ssh -o BatchMode=yes target hostname

ssh-keygen -F 192.168.56.20
```

Expected hostname: target.

Do not disable SSH host-key verification.

## 8. Repository Installation

The source repository is private. Authorized
repository access is required.

Configure a separate GitHub SSH key and register
its public key with the authorized GitHub account.

Verify GitHub authentication before cloning.

```bash
git clone git@github.com:sehernanx/LSVF.git

cd LSVF

git checkout v0.6.0
```

The v0.6.0 tag identifies the validated functional
release. Later documentation commits may be
available on the main branch.

## 9. Python Virtual Environment

From the repository root on Controller:

```bash
python3 -m venv .venv

source .venv/bin/activate

python -m pip install -r requirements.txt

python -m pip check
```

Reference dependency versions:

| Dependency | Version |
|------------|---------|
| Python | 3.14.4 |
| Paramiko | 5.1.0 |
| Pytest | 9.2.0 |
| Ansible Core | 2.22.1 |
| PyYAML | 6.0.4 |
| Jinja2 | 3.1.6 |
| Rich | 15.0.0 |
| Pytest-html | 4.2.0 |
| Pytest-cov | 7.1.0 |
| Coverage | 7.18.0 |

The requirements.txt file is the authoritative
dependency manifest for the reference release.

## 10. Assessment Inventory

Configuration file:

config/inventory.yaml

```yaml
targets:
  target:
    hostname: 192.168.56.20
    port: 22
    username: lsvf
    timeout: 10
    command_timeout: 30
    description: Ubuntu Server Security Test Environment
```

The hostname field identifies the remote system
used by the assessment engine.

## 11. Ansible Inventory

Configuration file:

config/ansible_inventory.yaml

```yaml
all:
  hosts:
    target:
      ansible_host: 192.168.56.20
      ansible_user: lsvf
      ansible_port: 22
      ansible_connection: ssh
      ansible_ssh_private_key_file: ~/.ssh/id_ed25519
      ansible_python_interpreter: /usr/bin/python3
      ansible_become_method: sudo
```

Both inventories must reference the same
authorized target, username and SSH port.

The reference implementation restricts remediation
execution to the target inventory identifier.

## 12. Assessment Helper Deployment

Review the scripts located in checks/ before
deploying them to Target.

From Controller:

```bash
for script in checks/*.sh; do
    bash -n "$script" || break
done
```

Resolve any syntax errors before proceeding.

Transfer the reviewed scripts to a temporary
directory owned by the target user:

```bash
ssh target 'mkdir -p -m 700 ~/lsvf-bootstrap'

scp checks/*.sh target:lsvf-bootstrap/

scp config/sudoers/90-lsvf-assessment \
    target:lsvf-bootstrap/
```

Open an interactive session on Target:

```bash
ssh -t target
```

Confirm the hostname before privileged operations:

```bash
hostname
```

Expected hostname: target.

Install the assessment scripts:

```bash
sudo install -d \
    -o root -g root -m 755 \
    /usr/local/libexec/lsvf

sudo install \
    -o root -g root -m 755 \
    ~/lsvf-bootstrap/*.sh \
    /usr/local/libexec/lsvf/
```

The deployed scripts must not be writable by
unprivileged users.

## 13. Restricted Assessment Privileges

On Target, validate the supplied sudoers file:

```bash
sudo visudo -cf \
    ~/lsvf-bootstrap/90-lsvf-assessment
```

Proceed only if the syntax validation succeeds.

Install the validated configuration:

```bash
sudo install \
    -o root -g root -m 440 \
    ~/lsvf-bootstrap/90-lsvf-assessment \
    /etc/sudoers.d/90-lsvf-assessment

sudo visudo -c
```

The reference configuration authorizes only the
following passwordless assessment commands:

```text
lsvf ALL=(root) NOPASSWD: /usr/sbin/sshd -T
lsvf ALL=(root) NOPASSWD: /usr/local/libexec/lsvf/check_empty_passwords.sh ""
lsvf ALL=(root) NOPASSWD: /usr/local/libexec/lsvf/check_firewall.sh ""
```

The empty quoted argument restricts helper execution
to invocations without command-line arguments.

Verify the restricted permissions:

```bash
sudo -k

sudo -n /usr/sbin/sshd -T

sudo -n /usr/local/libexec/lsvf/check_empty_passwords.sh

sudo -n /usr/local/libexec/lsvf/check_firewall.sh
```

Verify that unrelated privileged commands are not
available without authentication:

```bash
sudo -n /usr/bin/id
```

Expected result: authentication required or
permission denied.

This restriction does not remove the administrative
privileges available to the lsvf user through
authenticated sudo or other privileged groups.

Return to Controller:

```bash
exit
```

## 14. Ansible Connectivity Validation

From Controller:

```bash
ansible --version

ansible target -m ping

ansible target \
    -b \
    --ask-become-pass \
    -m command \
    -a "whoami"
```

Expected results:

- Ansible ping: pong.
- Privileged identity: root.

Run the preflight playbook:

```bash
ansible-playbook \
    playbooks/preflight.yaml \
    --ask-become-pass
```

Review all results before executing remediation.

## 15. Initial Security Assessment

From the repository root on Controller:

```bash
umask 077

set -o pipefail

python main.py assess \
    --target target \
    --report all

echo "Exit code: $?"
```

Acceptance criteria:

- SSH communication succeeds.
- The complete catalog contains 20 controls.
- All controls are evaluated.
- No unexpected ERROR results occur.
- JSON and HTML reports are generated.
- Report integrity verification succeeds.

A newly installed target may contain FAIL results.
These indicate policy deviations rather than
installation failure.

## 16. Automated Test Validation

Execute the complete regression suite:

```bash
python -m pytest \
    --cov=core \
    --cov=main \
    --cov-branch \
    --cov-report=term-missing \
    --cov-fail-under=99
```

Reference release results:

- 471 passing tests.
- 100 percent statement coverage.
- 99.82 percent combined coverage.
- Zero test failures.

The integration tests require a reachable and
properly configured Target.

## 17. Remediation Readiness

Before applying security changes:

- Create a VirtualBox snapshot.
- Preserve administrative console access.
- Verify SSH public-key authentication.
- Verify authenticated sudo access.
- Review the remediation catalog.
- Review the target-specific firewall rules.
- Ensure sufficient disk space.
- Refresh package metadata when necessary.

Preview eligible remediations:

```bash
python main.py remediate \
    --target target \
    --check \
    --report all
```

CHECK mode is not a substitute for configuration
backups or a tested recovery procedure.

The firewall playbook contains network-specific
configuration for the reference laboratory.

Do not execute APPLY operations against an
unreviewed or unauthorized environment.

## 18. Session Initialization

After restarting Controller, initialize the
framework environment:

```bash
cd ~/LSVF

source .venv/bin/activate

eval "$(ssh-agent -s)"

ssh-add ~/.ssh/id_ed25519

umask 077

set -o pipefail
```

Load the separate GitHub key only when repository
operations are required.

## 19. Troubleshooting

| Symptom | Recommended action |
|---------|--------------------|
| SSH connection refused | Verify target SSH service and network |
| SSH authentication failure | Verify authorized keys and SSH agent |
| Unknown SSH host key | Verify fingerprint through trusted console |
| Python command unavailable | Activate the virtual environment |
| Ansible authentication failure | Verify inventory and SSH credentials |
| Sudo authentication required | Verify restricted assessment permissions |
| Missing assessment helper | Verify helper installation and ownership |
| Security metadata unavailable | Refresh APT package indexes |
| Time synchronization failure | Review timedatectl and time service |
| Report generation failure | Verify disk space and directory ownership |
| GitHub permission denied | Verify repository access and GitHub SSH key |

Do not resolve authentication problems by disabling
host-key verification or granting unrestricted
passwordless administrative access.

## 20. Installation Acceptance Checklist

- [ ] Both virtual machines are operational.
- [ ] Host-only network connectivity is available.
- [ ] SSH public-key authentication succeeds.
- [ ] SSH host-key verification is enabled.
- [ ] Python virtual environment is active.
- [ ] Python dependencies are installed.
- [ ] Both inventories identify the same target.
- [ ] Assessment helpers are installed securely.
- [ ] Restricted sudoers configuration is valid.
- [ ] Ansible connectivity succeeds.
- [ ] Ansible preflight succeeds.
- [ ] All 20 controls can be evaluated.
- [ ] JSON and HTML reports are generated.
- [ ] SHA-256 integrity verification succeeds.
- [ ] Automated regression meets coverage threshold.
- [ ] A recovery snapshot is available.

## 21. Installation Scope and Limitations

The installation procedure is based on the
reference laboratory configuration.

Compatibility with other Linux distributions,
Ubuntu releases, Python versions and network
topologies has not been comprehensively validated.

Package availability and dependency compatibility
may change over time.

A snapshot provides a recovery option but does not
constitute proof of successful restoration.
