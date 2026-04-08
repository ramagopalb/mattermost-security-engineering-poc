"""
Vulnerability Manager — Mattermost Senior Security Engineer POC

Demonstrates automated vulnerability triage, incident response classification,
IAM policy analysis, and SOC 2 / ISO 27001 compliance control mapping.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0
CVSS_MEDIUM = 4.0


@dataclass
class Vulnerability:
    """A security vulnerability finding."""
    cve_id: str
    cvss_score: float
    package: str
    version: str
    fixed_version: str | None
    component: str
    exploitability: str  # "high" | "medium" | "low"
    internet_facing: bool


@dataclass
class VulnTriage:
    """Triage decision for a vulnerability."""
    vuln: Vulnerability
    priority: str   # "P0" | "P1" | "P2" | "P3"
    sla_hours: int
    action: str
    rationale: str


@dataclass
class IAMFinding:
    """An IAM misconfiguration finding."""
    principal: str
    policy_name: str
    issue: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    remediation: str


@dataclass
class ComplianceControl:
    """A SOC 2 / ISO 27001 compliance control."""
    control_id: str
    framework: str  # "SOC2" | "ISO27001"
    title: str
    implemented: bool
    evidence: list[str] = field(default_factory=list)


def triage_vulnerability(vuln: Vulnerability) -> VulnTriage:
    """Triage a vulnerability and assign priority + SLA."""
    if vuln.cvss_score >= CVSS_CRITICAL and vuln.internet_facing and vuln.exploitability == "high":
        return VulnTriage(vuln=vuln, priority="P0", sla_hours=4,
                          action="immediate_patch",
                          rationale="Critical CVSS, internet-facing, high exploitability")

    if vuln.cvss_score >= CVSS_CRITICAL or (vuln.cvss_score >= CVSS_HIGH and vuln.internet_facing):
        return VulnTriage(vuln=vuln, priority="P1", sla_hours=24,
                          action="emergency_patch",
                          rationale="Critical/high severity with exploit potential")

    if vuln.cvss_score >= CVSS_HIGH:
        return VulnTriage(vuln=vuln, priority="P2", sla_hours=72,
                          action="scheduled_patch",
                          rationale="High severity without immediate exploit risk")

    return VulnTriage(vuln=vuln, priority="P3", sla_hours=168,
                      action="track_and_patch",
                      rationale="Medium/low severity — next maintenance window")


def analyze_iam_policy(policy_doc: dict[str, Any]) -> list[IAMFinding]:
    """Analyze an IAM policy document for misconfigurations."""
    findings = []
    statements = policy_doc.get("Statement", [])

    for stmt in statements:
        effect = stmt.get("Effect", "")
        actions = stmt.get("Action", [])
        resources = stmt.get("Resource", [])
        principal = stmt.get("Principal", "unknown")

        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]

        # Check for wildcard admin
        if "*" in actions and "*" in resources and effect == "Allow":
            findings.append(IAMFinding(
                principal=str(principal),
                policy_name="unknown",
                issue="Wildcard admin permissions (Action:* Resource:*)",
                severity="CRITICAL",
                remediation="Replace with specific actions and resources following least privilege",
            ))

        # Check for privilege escalation paths
        escalation_actions = {"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
                               "iam:PassRole", "iam:AttachRolePolicy"}
        for action in actions:
            if action in escalation_actions and "*" in resources:
                findings.append(IAMFinding(
                    principal=str(principal),
                    policy_name="unknown",
                    issue=f"Privilege escalation risk: {action} on Resource:*",
                    severity="HIGH",
                    remediation=f"Restrict {action} to specific resource ARNs",
                ))

        # Check for public principal
        if principal == "*" and effect == "Allow":
            findings.append(IAMFinding(
                principal="*",
                policy_name="unknown",
                issue="Policy allows access from any AWS principal",
                severity="HIGH",
                remediation="Restrict Principal to specific AWS accounts or roles",
            ))

    return findings


def check_compliance_controls(controls: list[ComplianceControl]) -> dict[str, Any]:
    """Evaluate SOC 2 / ISO 27001 compliance posture."""
    total = len(controls)
    implemented = sum(1 for c in controls if c.implemented)
    not_implemented = [c for c in controls if not c.implemented]

    soc2_controls = [c for c in controls if c.framework == "SOC2"]
    iso_controls = [c for c in controls if c.framework == "ISO27001"]

    return {
        "total_controls": total,
        "implemented": implemented,
        "not_implemented": len(not_implemented),
        "compliance_pct": round((implemented / total * 100) if total > 0 else 0, 1),
        "soc2_controls": len(soc2_controls),
        "iso27001_controls": len(iso_controls),
        "gaps": [{"id": c.control_id, "title": c.title, "framework": c.framework}
                 for c in not_implemented],
    }


def classify_incident(event: dict[str, Any]) -> dict[str, str]:
    """Classify a security incident and recommend response."""
    event_type = event.get("type", "").lower()
    severity = event.get("severity", "low").lower()

    classification = {
        "incident_id": event.get("id", ""),
        "type": event_type,
        "severity": severity,
        "response_team": "security",
        "runbook": "",
        "escalate": "false",
    }

    if "ransomware" in event_type or "data_exfil" in event_type:
        classification["runbook"] = "IR-001-data-breach"
        classification["escalate"] = "true"
        classification["response_team"] = "incident-response"
    elif "brute_force" in event_type or "credential" in event_type:
        classification["runbook"] = "IR-002-account-compromise"
        classification["escalate"] = severity in ("critical", "high")
    elif "privilege_escalation" in event_type:
        classification["runbook"] = "IR-003-privilege-escalation"
        classification["escalate"] = "true"
    elif "anomalous_api" in event_type:
        classification["runbook"] = "IR-004-anomalous-activity"
        classification["escalate"] = severity == "critical"
    else:
        classification["runbook"] = "IR-000-generic"

    return classification
