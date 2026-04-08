"""
Tests for Mattermost Senior Security Engineer POC
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "security_automation"))
from vuln_manager import (
    Vulnerability, VulnTriage, IAMFinding, ComplianceControl,
    triage_vulnerability, analyze_iam_policy, check_compliance_controls, classify_incident,
    CVSS_CRITICAL, CVSS_HIGH,
)

TERRAFORM_ROOT = os.path.join(os.path.dirname(__file__), "..", "terraform")


# ── Terraform structure tests ─────────────────────────────────────────────

def test_terraform_main_exists():
    assert os.path.isfile(os.path.join(TERRAFORM_ROOT, "main.tf"))

def test_aws_security_module_exists():
    assert os.path.isfile(os.path.join(TERRAFORM_ROOT, "modules", "aws-security", "main.tf"))

def test_kubernetes_security_module_exists():
    assert os.path.isfile(os.path.join(TERRAFORM_ROOT, "modules", "kubernetes-security", "main.tf"))

def test_terraform_defines_guardduty():
    content = open(os.path.join(TERRAFORM_ROOT, "main.tf")).read()
    assert "guardduty" in content.lower()

def test_terraform_defines_security_hub():
    content = open(os.path.join(TERRAFORM_ROOT, "main.tf")).read()
    assert "securityhub" in content.lower()

def test_aws_module_has_iam_password_policy():
    content = open(os.path.join(TERRAFORM_ROOT, "modules", "aws-security", "main.tf")).read()
    assert "iam_account_password_policy" in content

def test_aws_module_has_cloudtrail():
    content = open(os.path.join(TERRAFORM_ROOT, "modules", "aws-security", "main.tf")).read()
    assert "aws_cloudtrail" in content

def test_aws_module_has_scp():
    content = open(os.path.join(TERRAFORM_ROOT, "modules", "aws-security", "main.tf")).read()
    assert "SERVICE_CONTROL_POLICY" in content or "organizations_policy" in content

def test_kubernetes_module_has_workload_identity():
    content = open(os.path.join(TERRAFORM_ROOT, "modules", "kubernetes-security", "main.tf")).read()
    assert "eks.amazonaws.com/role-arn" in content

def test_kubernetes_module_has_rbac():
    content = open(os.path.join(TERRAFORM_ROOT, "modules", "kubernetes-security", "main.tf")).read()
    assert "kubernetes_cluster_role" in content

def test_kubernetes_module_has_default_deny():
    content = open(os.path.join(TERRAFORM_ROOT, "modules", "kubernetes-security", "main.tf")).read()
    assert "default-deny" in content or "deny_all" in content


# ── Vulnerability triage tests ────────────────────────────────────────────

def _make_vuln(cvss=9.5, internet_facing=True, exploitability="high", fixed=True):
    return Vulnerability(
        cve_id="CVE-2024-1234", cvss_score=cvss, package="openssl",
        version="1.0.0", fixed_version="1.0.1" if fixed else None,
        component="backend", exploitability=exploitability,
        internet_facing=internet_facing,
    )

def test_critical_internet_high_exploitability_is_p0():
    vuln = _make_vuln(cvss=9.5, internet_facing=True, exploitability="high")
    triage = triage_vulnerability(vuln)
    assert triage.priority == "P0"
    assert triage.sla_hours == 4

def test_critical_not_internet_facing_is_p1():
    vuln = _make_vuln(cvss=9.5, internet_facing=False, exploitability="low")
    triage = triage_vulnerability(vuln)
    assert triage.priority == "P1"

def test_high_internet_facing_is_p1():
    vuln = _make_vuln(cvss=7.5, internet_facing=True, exploitability="medium")
    triage = triage_vulnerability(vuln)
    assert triage.priority == "P1"

def test_high_not_internet_facing_is_p2():
    vuln = _make_vuln(cvss=7.5, internet_facing=False, exploitability="low")
    triage = triage_vulnerability(vuln)
    assert triage.priority == "P2"
    assert triage.sla_hours == 72

def test_medium_severity_is_p3():
    vuln = _make_vuln(cvss=5.0, internet_facing=False, exploitability="low")
    triage = triage_vulnerability(vuln)
    assert triage.priority == "P3"
    assert triage.sla_hours == 168


# ── IAM policy analysis tests ─────────────────────────────────────────────

def test_wildcard_admin_is_critical():
    policy = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    findings = analyze_iam_policy(policy)
    assert any(f.severity == "CRITICAL" for f in findings)

def test_compliant_policy_has_no_findings():
    policy = {"Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject"],
        "Resource": "arn:aws:s3:::my-bucket/*",
    }]}
    findings = analyze_iam_policy(policy)
    assert len(findings) == 0

def test_public_principal_is_high():
    policy = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Principal": "*"}]}
    findings = analyze_iam_policy(policy)
    assert any(f.severity == "HIGH" for f in findings)

def test_iam_passrole_on_wildcard_is_high():
    policy = {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}
    findings = analyze_iam_policy(policy)
    assert any(f.severity == "HIGH" for f in findings)


# ── Compliance control tests ──────────────────────────────────────────────

def test_full_compliance_100_pct():
    controls = [
        ComplianceControl("CC6.1", "SOC2", "Logical access controls", True, ["cloudtrail-logs"]),
        ComplianceControl("CC7.2", "SOC2", "Vulnerability management", True, ["crowdstrike"]),
    ]
    result = check_compliance_controls(controls)
    assert result["compliance_pct"] == 100.0
    assert result["not_implemented"] == 0

def test_partial_compliance():
    controls = [
        ComplianceControl("CC6.1", "SOC2", "Logical access controls", True),
        ComplianceControl("CC7.2", "SOC2", "Vulnerability management", False),
    ]
    result = check_compliance_controls(controls)
    assert result["compliance_pct"] == 50.0
    assert len(result["gaps"]) == 1

def test_mixed_frameworks():
    controls = [
        ComplianceControl("CC6.1", "SOC2", "Access controls", True),
        ComplianceControl("A.9.1.1", "ISO27001", "Access control policy", True),
    ]
    result = check_compliance_controls(controls)
    assert result["soc2_controls"] == 1
    assert result["iso27001_controls"] == 1


# ── Incident classification tests ─────────────────────────────────────────

def test_data_exfil_escalates():
    event = {"id": "INC-001", "type": "data_exfil", "severity": "critical"}
    result = classify_incident(event)
    assert result["runbook"] == "IR-001-data-breach"
    assert result["escalate"] == "true"

def test_brute_force_gets_account_compromise_runbook():
    event = {"id": "INC-002", "type": "brute_force", "severity": "high"}
    result = classify_incident(event)
    assert result["runbook"] == "IR-002-account-compromise"

def test_privilege_escalation_escalates():
    event = {"id": "INC-003", "type": "privilege_escalation", "severity": "high"}
    result = classify_incident(event)
    assert result["runbook"] == "IR-003-privilege-escalation"
    assert result["escalate"] == "true"

def test_unknown_event_gets_generic_runbook():
    event = {"id": "INC-004", "type": "unknown_event", "severity": "low"}
    result = classify_incident(event)
    assert result["runbook"] == "IR-000-generic"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
