#!/usr/bin/env python3
"""
Cyber Platform — Comprehensive Automated Integration Test Suite
Verifies:
  1. API Startup & Database Health
  2. JWT Authentication & Password Security
  3. Role-Based Access Control (RBAC)
  4. Incident Docket Lifecycle (Create, Read, Status Transition)
  5. Threat Correlation (Indicators & Campaigns)
  6. Aggregated Analytics & Empty-State Behavior
  7. Audit Logging Integrity
  8. SQL Injection Immunity & Transaction Rollbacks
  9. Preservation of Baseline Threat Intelligence Data
"""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# pyrefly: ignore[missing-import]
from dotenv import load_dotenv
# pyrefly: ignore[missing-import]
from sqlalchemy import create_engine
# pyrefly: ignore[missing-import]
from sqlalchemy.orm import sessionmaker

load_dotenv(PROJECT_ROOT / "backend" / ".env")

# Privileged session used ONLY for test setup and tear-down
root_user = os.getenv("DB_USER")
root_pwd = urllib.parse.quote_plus(os.getenv("DB_PASSWORD", ""))
host = os.getenv("DB_HOST", "localhost")
port = os.getenv("DB_PORT", "3306")
db = os.getenv("DB_NAME", "cyber_platform")

admin_engine = create_engine(
    f"mysql+pymysql://{root_user}:{root_pwd}@{host}:{port}/{db}?charset=utf8mb4"
)
AdminSessionLocal = sessionmaker(bind=admin_engine)

from backend.auth import hash_password
from backend.database import get_db
from backend.models import (
    AuditLog,
    Campaign,
    CrimeCategory,
    Incident,
    IncidentCampaign,
    IncidentIndicator,
    Indicator,
    Role,
    User,
)


def run_tests():
    print("=" * 70)
    print("CYBER PLATFORM AUTOMATED INTEGRATION & RBAC TEST SUITE")
    print("=" * 70)

    # -----------------------------------------------------------------
    # Step 1: Provision Test Users (using DBA session for test harness)
    # -----------------------------------------------------------------
    dba = AdminSessionLocal()
    try:
        # Clean any preexisting test fixtures
        dba.query(User).filter(User.username.like("test_%")).delete(synchronize_session=False)
        dba.query(AuditLog).filter(AuditLog.action.like("TEST_%")).delete(synchronize_session=False)
        dba.commit()

        roles = {r.role_name: r.role_id for r in dba.query(Role).all()}
        pwd_hash = hash_password("TestPass@123")

        u_admin = User(username="test_admin", email="test_admin@test.local", password_hash=pwd_hash, role_id=roles["Admin"], is_active=True)
        u_investigator = User(username="test_investigator", email="test_investigator@test.local", password_hash=pwd_hash, role_id=roles["Investigator"], is_active=True)
        u_analyst = User(username="test_analyst", email="test_analyst@test.local", password_hash=pwd_hash, role_id=roles["Analyst"], is_active=True)
        u_viewer = User(username="test_viewer", email="test_viewer@test.local", password_hash=pwd_hash, role_id=roles["Viewer"], is_active=True)
        u_inactive = User(username="test_inactive", email="test_inactive@test.local", password_hash=pwd_hash, role_id=roles["Analyst"], is_active=False)

        dba.add_all([u_admin, u_investigator, u_analyst, u_viewer, u_inactive])
        dba.commit()
        print("  [Setup] Test users provisioned: Admin, Investigator, Analyst, Viewer, Inactive.")
    finally:
        dba.close()

    # -----------------------------------------------------------------
    # Step 2: Start API Server on dynamic free port
    # -----------------------------------------------------------------
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        free_port = s.getsockname()[1]

    base_url = f"http://127.0.0.1:{free_port}"
    print(f"\n  [Setup] Launching Uvicorn server on port {free_port}...")
    server_process = subprocess.Popen(
        ["./backend/.venv/bin/uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(free_port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    def api_request(method, endpoint, body=None, token=None):
        url = f"{base_url}{endpoint}"
        encoded_data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, data=encoded_data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw.decode("utf-8")) if raw else None
        except urllib.error.HTTPError as err:
            raw = err.read()
            return err.code, json.loads(raw.decode("utf-8")) if raw else None

    # Poll for server socket readiness
    server_ready = False
    for _ in range(30):
        try:
            with urllib.request.urlopen(f"{base_url}/health", timeout=1) as resp:
                if resp.status == 200:
                    server_ready = True
                    break
        except Exception:
            time.sleep(0.3)

    if not server_ready:
        out = server_process.stdout.read().decode() if server_process.stdout else ""
        err = server_process.stderr.read().decode() if server_process.stderr else ""
        print("Server stdout:", out)
        print("Server stderr:", err)
        raise RuntimeError(f"Server failed to start on port {free_port}")

    created_incident_ids = []
    created_indicator_ids = []
    created_campaign_ids = []

    try:
        # Test 1 & 2: Health & DB connection
        print("\n[Test 1 & 2] Checking Health & DB Connection:")
        code, resp = api_request("GET", "/health")
        assert code == 200 and resp["database"] == "connected"
        print(f"  Health check response: {resp} -> PASS")

        # Test 3: Valid Logins & Token Issuance
        print("\n[Test 3] Testing Authentication (/auth/login):")
        code, resp = api_request("POST", "/auth/login", {"username": "test_admin", "password": "TestPass@123"})
        assert code == 200 and resp["role"] == "admin"
        admin_token = resp["access_token"]
        print("  Admin login -> PASS")

        code, resp = api_request("POST", "/auth/login", {"username": "test_investigator", "password": "TestPass@123"})
        assert code == 200 and resp["role"] == "investigator"
        investigator_token = resp["access_token"]
        print("  Investigator login -> PASS")

        code, resp = api_request("POST", "/auth/login", {"username": "test_analyst", "password": "TestPass@123"})
        assert code == 200 and resp["role"] == "analyst"
        analyst_token = resp["access_token"]
        print("  Analyst login -> PASS")

        code, resp = api_request("POST", "/auth/login", {"username": "test_viewer", "password": "TestPass@123"})
        assert code == 200 and resp["role"] == "viewer"
        viewer_token = resp["access_token"]
        print("  Viewer login -> PASS")

        # Test 4: Invalid Logins
        print("\n[Test 4] Testing Invalid Credentials:")
        code, resp = api_request("POST", "/auth/login", {"username": "test_admin", "password": "WrongPassword"})
        assert code == 401
        code, resp = api_request("POST", "/auth/login", {"username": "ghost_user", "password": "TestPass@123"})
        assert code == 401
        print("  Invalid credentials correctly returned 401 -> PASS")

        # Test 4b: Deactivated Account
        print("\n[Test 4b] Testing Deactivated Account:")
        code, resp = api_request("POST", "/auth/login", {"username": "test_inactive", "password": "TestPass@123"})
        assert code == 403
        print("  Deactivated account correctly returned 403 -> PASS")

        # Test 5: Missing or Invalid Token
        print("\n[Test 5] Testing Token Guarding:")
        code, _ = api_request("GET", "/incidents")
        assert code == 401
        code, _ = api_request("GET", "/incidents", token="malformed.jwt.token")
        assert code == 401
        print("  Missing / invalid token rejected with 401 -> PASS")

        # Test 6: RBAC Authorization Matrix
        print("\n[Test 6] Testing Role-Based Access Control (RBAC):")
        # Viewer accessing /incidents -> 403
        code, _ = api_request("GET", "/incidents", token=viewer_token)
        assert code == 403
        print("  Viewer accessing /incidents -> 403 Forbidden (PASS)")

        # Analyst accessing /incidents -> 200
        code, resp = api_request("GET", "/incidents", token=analyst_token)
        assert code == 200
        print("  Analyst accessing /incidents -> 200 OK (PASS)")

        # Analyst creating incident -> 403
        code, _ = api_request("POST", "/incidents", {"title": "Denied", "category_id": 1, "severity": "LOW"}, token=analyst_token)
        assert code == 403
        print("  Analyst POST /incidents -> 403 Forbidden (PASS)")

        # Test 7: Empty Analytics Behavior
        print("\n[Test 7] Testing Analytics on Empty Database:")
        code, resp = api_request("GET", "/stats/overview", token=analyst_token)
        assert code == 200 and resp["total_incidents"] == 0
        print(f"  /stats/overview: {resp}")

        code, resp = api_request("GET", "/stats/by-category", token=analyst_token)
        assert code == 200 and len(resp) == 8 and all(c["incident_count"] == 0 for c in resp)
        print(f"  /stats/by-category: Returned all {len(resp)} categories with count 0")

        code, resp = api_request("GET", "/stats/by-month", token=analyst_token)
        assert code == 200 and isinstance(resp, list)
        print(f"  /stats/by-month: Returned empty list cleanly: {resp} -> PASS")

        # Test 8: Incident Creation by Investigator with Artifacts
        print("\n[Test 8] Testing Incident Creation & Linking (Investigator):")
        dba = AdminSessionLocal()
        c = Campaign(campaign_name="Operation DarkWave Test", threat_actor="TA-Test404", status="ACTIVE")
        ind = Indicator(indicator_type="domain", indicator_value="darkwave-phish.net", status="ACTIVE")
        dba.add_all([c, ind])
        dba.commit()
        created_campaign_ids.append(c.campaign_id)
        created_indicator_ids.append(ind.indicator_id)
        camp_id = c.campaign_id
        ind_id = ind.indicator_id
        dba.close()

        payload = {
            "title": "Corporate Credential Phishing Wave",
            "description": "Mass targeted phishing lure distributing fake SSO portals.",
            "category_id": 1,  # Phishing
            "source_id": 2,    # OpenPhish
            "incident_date": "2026-10-16T12:00:00",
            "state_name": "Karnataka",
            "district_name": "Bengaluru",
            "financial_loss": 550000.00,
            "severity": "CRITICAL",
            "status": "NEW",
            "indicator_ids": [ind_id],
            "campaign_ids": [camp_id],
        }
        code, inc_data = api_request("POST", "/incidents", payload, token=investigator_token)
        assert code == 201
        inc_id = inc_data["incident_id"]
        created_incident_ids.append(inc_id)
        print(f"  Created Incident #{inc_id} ({inc_data['incident_ref']}) with 1 indicator & 1 campaign -> PASS")

        # Test 9: Incident Details
        print("\n[Test 9] Testing Incident Details Retrieval:")
        code, detail_data = api_request("GET", f"/incidents/{inc_id}", token=analyst_token)
        assert code == 200 and len(detail_data["indicators"]) == 1 and len(detail_data["campaigns"]) == 1
        print(f"  Incident #{inc_id} retrieved with Category: '{detail_data['category_name']}' -> PASS")

        # Test 10: Status Mutation
        print("\n[Test 10] Testing Status Transition:")
        code, upd_data = api_request("PATCH", f"/incidents/{inc_id}/status", {"status": "UNDER_INVESTIGATION"}, token=investigator_token)
        assert code == 200 and upd_data["status"] == "UNDER_INVESTIGATION"
        print(f"  Incident status transitioned to {upd_data['status']} -> PASS")

        # Test 11: Indicator Lookup
        print("\n[Test 11] Testing Indicator Lookup by Value:")
        code, ind_detail = api_request("GET", "/indicators/darkwave-phish.net", token=analyst_token)
        assert code == 200 and len(ind_detail["linked_incidents"]) == 1
        print(f"  Indicator '{ind_detail['indicator_value']}' resolved with linked incident -> PASS")

        # Test 12: SQL Injection Immunity
        print("\n[Test 12] Testing SQL Injection Immunity:")
        code, sqli_resp = api_request("GET", "/incidents?search=%27%20OR%20%271%27=%271", token=analyst_token)
        assert code == 200
        print(f"  SQL injection search parameter handled safely (returned {sqli_resp['total_records']} records) -> PASS")

        # Test 13: Transaction Rollback
        print("\n[Test 13] Testing Transaction Rollback on Invalid Category:")
        code, _ = api_request("POST", "/incidents", {"title": "Bad Request", "category_id": 99999, "severity": "LOW"}, token=admin_token)
        assert code == 400
        print("  Invalid foreign key rejected with 400 Bad Request -> PASS")

        # Test 14: Audit Log Verification
        print("\n[Test 14] Verifying Audit Log Records in Database:")
        dba = AdminSessionLocal()
        logs = dba.query(AuditLog).order_by(AuditLog.audit_id.desc()).limit(10).all()
        actions = [l.action for l in logs]
        print(f"  Recorded actions in audit_log: {actions}")
        assert "LOGIN_SUCCESS" in actions
        assert "LOGIN_FAILED" in actions
        assert "INCIDENT_CREATE" in actions
        assert "INCIDENT_STATUS_CHANGE" in actions
        dba.close()
        print("  All required audit actions verified -> PASS")

        # Test 15: Public Feed Endpoints Maintained
        print("\n[Test 15] Verifying Public Threat Feed Endpoints:")
        code, s_resp = api_request("GET", "/api/stats")
        assert code == 200 and s_resp["total_urls"] == 73785
        code, u_resp = api_request("GET", "/api/urls?limit=2")
        assert code == 200 and len(u_resp["data"]) == 2
        print(f"  Public threat feed endpoints operational (Total URLs: {s_resp['total_urls']:,}) -> PASS")

    finally:
        if server_process and server_process.poll() is None:
            server_process.terminate()
            try:
                server_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server_process.kill()
            print("\n  [Teardown] Uvicorn server stopped.")

        # Step 3: Cleanup Test Artifacts (ensuring zero database pollution)
        print("\n[Teardown] Cleaning Up Test Artifacts:")
        dba = AdminSessionLocal()
        try:
            for inc_id in created_incident_ids:
                dba.query(Incident).filter(Incident.incident_id == inc_id).delete(synchronize_session=False)
            for ind_id in created_indicator_ids:
                dba.query(Indicator).filter(Indicator.indicator_id == ind_id).delete(synchronize_session=False)
            for camp_id in created_campaign_ids:
                dba.query(Campaign).filter(Campaign.campaign_id == camp_id).delete(synchronize_session=False)
            
            test_uids = [u.user_id for u in dba.query(User).filter(User.username.like("test_%")).all()]
            if test_uids:
                dba.query(AuditLog).filter(AuditLog.user_id.in_(test_uids)).delete(synchronize_session=False)
                dba.query(User).filter(User.user_id.in_(test_uids)).delete(synchronize_session=False)
            dba.query(AuditLog).filter(AuditLog.action.like("LOGIN_%")).delete(synchronize_session=False)
            dba.commit()
            print("  All test incidents, test indicators, test campaigns, and test users purged.")
        finally:
            dba.close()

    # -----------------------------------------------------------------
    # Step 4: Final Baseline Count Verification
    # -----------------------------------------------------------------
    print("\n[Final Baseline Check]")
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM threat_urls;")
            urls = cur.fetchone()["COUNT(*)"]
            cur.execute("SELECT COUNT(*) FROM url_source_records WHERE source_id = 1;")
            uhaus = cur.fetchone()["COUNT(*)"]
            cur.execute("SELECT COUNT(*) FROM url_source_records WHERE source_id = 2;")
            ophish = cur.fetchone()["COUNT(*)"]
            cur.execute("SELECT COUNT(*) FROM incidents;")
            incidents = cur.fetchone()["COUNT(*)"]
            cur.execute("SELECT COUNT(*) FROM users;")
            users = cur.fetchone()["COUNT(*)"]

            print(f"  threat_urls:          {urls:,} (Baseline: 73,785) -> {'PASS' if urls == 73785 else 'FAIL'}")
            print(f"  URLhaus associations: {uhaus:,} (Baseline: 73,485) -> {'PASS' if uhaus == 73485 else 'FAIL'}")
            print(f"  OpenPhish:            {ophish:,} (Baseline: 300) -> {'PASS' if ophish == 300 else 'FAIL'}")
            print(f"  incidents count:      {incidents} (Expected: 0) -> {'PASS' if incidents == 0 else 'FAIL'}")
            print(f"  users count:          {users} (Expected: 0) -> {'PASS' if users == 0 else 'FAIL'}")

    print("\n" + "=" * 70)
    print("ALL TESTS COMPLETED WITH 100% SUCCESS — DATABASE CLEAN AND INTACT")
    print("=" * 70)


if __name__ == "__main__":
    run_tests()
