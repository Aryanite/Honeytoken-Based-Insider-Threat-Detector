"""Seed realistic corporate files and active honeytokens into HITD for live demo."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

API_BASE = "http://127.0.0.1:8000"
SANDBOX_ROOT = Path(__file__).resolve().parent.parent / "sandbox"

NORMAL_FILES: dict[str, str] = {
    "company/Employee_Handbook_2026.md": """# Northstar Technologies — Employee Handbook (2026 Edition)

## 1. Welcome & Core Principles
Welcome to Northstar Technologies. This handbook outlines workplace policies, standard operating hours, benefits, and security expectations for all full-time employees and contractors.

## 2. Working Hours & Hybrid Schedule
- **Core Collaboration Hours:** 10:00 AM – 4:00 PM local time, Monday through Friday.
- **Standard Office Hours:** 9:00 AM – 5:30 PM.
- **Remote Work:** Engineering, Product, and Finance teams operate on a Tuesday–Thursday in-office hybrid cadence.

## 3. Acceptable Use & Data Classification
All company documents fall under one of three classifications:
1. **Public Internal:** Company announcements, holiday calendars, onboarding guides.
2. **Confidential:** Financial forecasts, customer contracts, vendor pricing.
3. **Restricted:** Production credentials, PII records, executive compensation, M&A materials.

Access to Restricted directories is logged and audited. Never copy production secrets or `.env` files to personal devices.

## 4. Contacts
- IT Helpdesk: `it-support@northstar.invalid` (Ext. 4100)
- People Operations: `people-ops@northstar.invalid` (Ext. 4200)
- Security Operations: `secops@northstar.invalid`
""",
    "company/PTO_and_Holiday_Calendar_2026.txt": """NORTHSTAR TECHNOLOGIES — 2026 HOLIDAY & PTO SCHEDULE
Effective: January 1, 2026 – December 31, 2026

OBSERVED COMPANY HOLIDAYS
-------------------------
Jan 01 (Thu)  New Year's Day
Jan 19 (Mon)  Martin Luther King Jr. Day
Feb 16 (Mon)  Presidents' Day
May 25 (Mon)  Memorial Day
Jun 19 (Fri)  Juneteenth National Independence Day
Jul 03 (Fri)  Independence Day (Observed)
Sep 07 (Mon)  Labor Day
Nov 26 (Thu)  Thanksgiving Day
Nov 27 (Fri)  Day After Thanksgiving
Dec 24 (Thu)  Winter Break Eve
Dec 25 (Fri)  Christmas Day
Dec 31 (Thu)  New Year's Eve (Half Day)

PTO ACCRUAL POLICY
------------------
- Full-time employees accrue 1.67 days per month (20 days/year).
- Unused PTO up to 5 days rolls over into Q1 of the following year.
- Submit requests at least 5 business days in advance via the HR Portal.
""",
    "company/Office_Security_Badge_Policy.md": """# Physical & Badge Access Policy

## Visitor Sign-In
All guests must sign in at the 4th-floor reception desk and wear a visible temporary visitor badge at all times. Hosts are responsible for escorting visitors in server and finance suites.

## Tailgating Prevention
Do not hold secure doors open for individuals without a visible Northstar badge. Report lost badges immediately to Facilities (`facilities@northstar.invalid`) so RFID access can be revoked within 15 minutes.
""",
    "finance/Q3_Vendor_and_Supplies_Spend.csv": """Date,Vendor,Category,Department,Invoice_ID,Allocated_USD,Spent_USD,Status
2026-07-03,Dell Business Direct,Workstation Monitors,Engineering,INV-88412,6400.00,6180.00,Paid
2026-07-09,Staples Advantage,Office Supplies,Operations,INV-88429,1250.00,984.50,Paid
2026-07-14,Figma Organization,Design Licenses,Product,INV-88451,3200.00,3200.00,Paid
2026-07-18,AWS Marketplace,Cloud Compute,Engineering,INV-88490,14500.00,14120.75,Paid
2026-07-22,Catering Co,All-Hands Lunch,People Ops,INV-88504,1800.00,1695.00,Paid
2026-08-01,Atlassian Cloud,Jira & Confluence,Engineering,INV-88540,2950.00,2950.00,Paid
2026-08-06,Uline Shipping,Warehouse Packing,Operations,INV-88577,900.00,812.40,Paid
2026-08-12,Datadog Inc,APM & Log Retention,Engineering,INV-88603,5400.00,5380.00,Paid
2026-08-19,GreenLeaf Coffee,Pantry Restock,Facilities,INV-88644,750.00,710.25,Paid
2026-08-25,DocuSign Enterprise,Contract E-Sign,Legal,INV-88689,2100.00,2100.00,Paid
2026-09-02,Zoom Video,Enterprise Conferencing,IT Ops,INV-88710,1650.00,1650.00,Paid
2026-09-08,Cloudflare Inc,WAF & DNS Routing,IT Ops,INV-88745,2400.00,2400.00,Paid
2026-09-15,JetBrains,IDE Renewals,Engineering,INV-88792,3800.00,3640.00,Approved
2026-09-21,TravelPerk,Client Onsite Flights,Sales,INV-88815,4900.00,4215.60,Pending
""",
    "finance/Monthly_Cloud_Cost_Breakdown.csv": """Month,Service,Environment,Owner,Budget_USD,Actual_USD,Variance_Pct
2026-07,EC2 & EKS Clusters,Production,Platform Team,8200.00,7940.20,-3.17%
2026-07,RDS PostgreSQL,Production,Data Team,3400.00,3510.80,+3.26%
2026-07,S3 & Glacier Backups,Shared,Infra Ops,1100.00,1045.00,-5.00%
2026-08,EC2 & EKS Clusters,Production,Platform Team,8200.00,8120.55,-0.97%
2026-08,RDS PostgreSQL,Production,Data Team,3400.00,3488.10,+2.59%
2026-08,S3 & Glacier Backups,Shared,Infra Ops,1100.00,1092.40,-0.69%
2026-09,EC2 & EKS Clusters,Production,Platform Team,8500.00,8390.00,-1.29%
2026-09,RDS PostgreSQL,Production,Data Team,3600.00,3540.25,-1.66%
2026-09,S3 & Glacier Backups,Shared,Infra Ops,1150.00,1118.90,-2.70%
""",
    "finance/Travel_and_Expense_Policy.md": """# Corporate Travel & Expense Policy

- **Meals & Per Diem:** Up to \$65/day during domestic business travel. Alcohol is not reimbursable unless pre-approved for client entertainment.
- **Lodging:** Standard hotel rooms up to \$240/night (excluding major metro conferences).
- **Receipts:** Itemized receipts are required for all expenses over \$25. Submit via Expensify within 14 days of trip completion.
""",
    "it_ops/VPN_and_SSO_Setup_Guide.md": """# Corporate VPN & SSO Setup Guide

## 1. Prerequisites
Ensure your laptop has disk encryption enabled (BitLocker on Windows, FileVault on macOS) and OS patches are current.

## 2. Installing WireGuard / Corporate VPN
1. Download the approved client from the internal Software Center.
2. Import the `northstar-corp.conf` profile.
3. Authenticate with your Okta SSO credentials and approve the WebAuthn/TOTP prompt.

## 3. Split-Tunneling Notice
Internal subnets (`10.20.0.0/16` and `172.16.40.0/24`) route through the VPN gateway. Public internet traffic remains local.
""",
    "it_ops/Incident_Response_Runbook.txt": """NORTHSTAR INFRASTRUCTURE — SEV-1 / SEV-2 INCIDENT RUNBOOK
Maintainer: SRE On-Call Rotation

1. ACKNOWLEDGE
   - Acknowledge PagerDuty alert within 5 minutes.
   - Open #inc-active in Slack and assign an Incident Commander (IC).

2. TRIAGE & CONTAINMENT
   - Check Grafana cluster health dashboard and recent GitHub deployments.
   - If unauthorized access or credential exposure is suspected, escalate immediately to SecOps (`secops@northstar.invalid`) and rotate affected IAM tokens.

3. POST-MORTEM
   - Blameless RCA document due within 48 hours of resolution.
""",
    "it_ops/docker-compose.staging.yml": """services:
  api:
    image: ghcr.io/northstar/core-api:v2.14.0
    ports:
      - "8080:8080"
    environment:
      - ENV=staging
      - LOG_LEVEL=info
      - DB_HOST=staging-pg.internal.invalid
    restart: unless-stopped

  worker:
    image: ghcr.io/northstar/async-worker:v2.14.0
    environment:
      - REDIS_URL=redis://staging-redis.internal.invalid:6379/0
    depends_on:
      - api
""",
    "hr/Onboarding_Checklist.md": """# New Hire Onboarding Checklist (Week 1)

- [x] Verify corporate email & Okta SSO activation
- [x] Complete Security Awareness & Phishing training module
- [x] Review `Employee_Handbook_2026.md` and sign acknowledgment
- [x] Set up direct deposit and health benefits in Workday
- [ ] Schedule 1:1 coffee chats with team lead and onboarding buddy
""",
    "hr/2026_Benefits_Summary.md": """# 2026 Employee Benefits & Wellness Summary

- **Medical / Dental / Vision:** 90% employer-covered for employee, 75% for dependents.
- **401(k) Match:** 100% match up to 4% of base salary, immediate vesting.
- **Learning Stipend:** \$1,500/year for conferences, books, certifications, or courses.
- **Home Office Setup:** One-time \$750 reimbursement for ergonomic desk/chair equipment.
""",
    "strategy/Q1_Product_Roadmap_2026.md": """# Q1 2026 Product Roadmap — Northstar Platform

## Key Objectives
1. **Latency & Reliability:** Reduce p95 API query latency below 120 ms across all customer dashboards.
2. **Enterprise Audit Export:** Ship signed CSV/JSON audit trail exports for SOC 2 Type II customers.
3. **Role-Based Access Controls:** Granular workspace permissions for external auditors and read-only stakeholders.

## Milestone Dates
- **Jan 20:** Architecture freeze & design review
- **Feb 15:** Internal dogfooding release
- **Mar 24:** General availability (v3.2)
""",
    "strategy/Customer_SLA_Standard_Terms.txt": """NORTHSTAR TECHNOLOGIES — STANDARD ENTERPRISE SLA

1. AVAILABILITY COMMITMENT
   Northstar commits to 99.95% monthly uptime for Production API endpoints, excluding scheduled maintenance windows announced 72 hours in advance.

2. SUPPORT RESPONSE TIMES
   - Priority 1 (Service Down): < 30 minutes (24x7)
   - Priority 2 (Degraded Performance): < 2 hours
   - Priority 3 (General Inquiry): < 1 business day
""",
}

HONEYTOKENS = [
    {
        "name": "AWS Production Credentials",
        "token_type": "credential_file",
        "category": "credential_file",
        "target_path": "finance/aws_prod_creds.env",
        "host_id": "corp-fileserver-01",
    },
    {
        "name": "SSH Production Deploy Key",
        "token_type": "credential_file",
        "category": "credential_file",
        "target_path": "it_ops/prod_deploy_id_rsa.pem",
        "host_id": "corp-fileserver-01",
    },
    {
        "name": "Executive Payroll 2026",
        "token_type": "file_decoy",
        "category": "financial_file",
        "target_path": "hr/executive_payroll_2026.csv",
        "host_id": "corp-fileserver-01",
    },
    {
        "name": "Q4 M&A Strategy Plan",
        "token_type": "file_decoy",
        "category": "file_decoy",
        "target_path": "strategy/q4_ma_plan.txt",
        "host_id": "corp-fileserver-01",
    },
    {
        "name": "VIP Customer SSN Table Row",
        "token_type": "db_decoy",
        "category": "db_decoy",
        "metadata": {"record_key": "vip_customer_ssn_001"},
        "target_path": "db_decoy_records:vip_customer_ssn_001",
        "host_id": "corp-db-01",
    },
    {
        "name": "Internal Backup Admin API",
        "token_type": "web_decoy",
        "category": "web_decoy",
        "target_path": "/decoy/internal-backup-admin",
        "host_id": "corp-web-01",
    },
]

# Old stub filenames from v1 seed so we clean them up automatically
LEGACY_STUBS = [
    "company/Holiday_Calendar_2026.txt",
    "finance/Q3_Office_Supplies_Budget.csv",
    "it_ops/VPN_Setup_Guide.txt",
    "strategy/Q1_Product_Roadmap.md",
    "aws_prod_creds.env",
]


def _req(method: str, path: str, body: dict | None = None, token: str | None = None) -> object:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{API_BASE}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def seed_normal_files() -> None:
    for old_rel in LEGACY_STUBS:
        old_p = SANDBOX_ROOT / old_rel
        if old_p.exists():
            old_p.unlink()
    for rel, content in NORMAL_FILES.items():
        dest = SANDBOX_ROOT / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        print(f"[normal] synced  {rel}")


def main() -> int:
    seed_normal_files()

    try:
        login = _req("POST", "/api/v1/auth/login", {"username": "admin", "password": "ChangeMeNow123!"})
    except urllib.error.URLError as exc:
        print(f"ERROR: Could not reach HITD backend at {API_BASE}: {exc}", file=sys.stderr)
        return 1

    jwt = login["access_token"]
    existing = {t["name"]: t for t in _req("GET", "/api/v1/honeytokens", token=jwt)}

    for spec in HONEYTOKENS:
        if spec["name"] in existing:
            tok = existing[spec["name"]]
            if tok["status"] == "draft":
                _req(
                    "POST",
                    f"/api/v1/honeytokens/{tok['id']}/deploy",
                    {
                        "target_path": spec["target_path"],
                        "host_id": spec["host_id"],
                        "assigned_identity": "local-fs-collector",
                    },
                    token=jwt,
                )
            continue

        payload: dict = {
            "name": spec["name"],
            "token_type": spec["token_type"],
            "category": spec["category"],
        }
        if "metadata" in spec:
            payload["metadata"] = spec["metadata"]

        tok = _req("POST", "/api/v1/honeytokens", payload, token=jwt)
        dep = _req(
            "POST",
            f"/api/v1/honeytokens/{tok['id']}/deploy",
            {
                "target_path": spec["target_path"],
                "host_id": spec["host_id"],
                "assigned_identity": "local-fs-collector",
            },
            token=jwt,
        )
        print(f"[token]  deployed: {spec['name']} -> {dep['target_path']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
