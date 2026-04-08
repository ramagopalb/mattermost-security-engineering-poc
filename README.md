# Mattermost Senior Security Engineer POC

Demonstrates enterprise security engineering with multi-cloud IAM hardening, Kubernetes workload identity, Go security automation for vulnerability management, incident response runbooks, and compliance-as-code frameworks.

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│              Multi-Cloud Security Engineering Platform            │
│  ┌─────────────┐  ┌─────────────┐  ┌────────────────────────┐   │
│  │  AWS IAM    │  │  Kubernetes │  │  Go Security           │   │
│  │  Hardening  │  │  Workload   │  │  Automation            │   │
│  │  + SCPs     │  │  Identity   │  │  Vuln Management       │   │
│  └─────────────┘  └─────────────┘  └────────────────────────┘   │
│                        ↓                                          │
│              Terraform Security Baselines                         │
│              Compliance-as-Code | Incident Response              │
└──────────────────────────────────────────────────────────────────┘
```

## Tech Stack

- **AWS IAM**: Least-privilege roles, SCPs, and permission boundaries
- **Kubernetes RBAC + Workload Identity**: Zero-trust service accounts
- **Go**: Security automation for vulnerability triage and incident response
- **Terraform**: Security baseline as code for multi-cloud environments
- **Compliance**: SOC 2 / ISO 27001 control mappings

## Running Tests

```bash
cd tests && pip install pytest && pytest test_security_engineering.py -v
```
