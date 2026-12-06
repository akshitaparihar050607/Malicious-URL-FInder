# Cyber Platform — Persistent Handoff & Progress Report

**Document Location:** `docs/ANTIGRAVITY_HANDOFF.md`  
**Last Updated:** 2026-10-16 (Antigravity Session — All Phase 3 Requirements Verified)  
**Project Root:** `/Users/riniparihar/Documents/cyber-platform`

---

## A. Project Objective

The **Cybercrime Intelligence and Threat Analysis Platform (Cyber Platform)** is a production-oriented intelligence analysis and incident response backend built with FastAPI, SQLAlchemy 2.x, PyMySQL, and MySQL 9.7.1.

It ingests live threat intelligence feeds (malware URLs and phishing feeds from URLhaus and OpenPhish), maintains threat indicators, tracks cybercrime campaigns, manages cybercrime incident dockets aligned with crime categories, provides aggregated analytics, and enforces strict JWT-based Role-Based Access Control (RBAC) and audit logging for security analysts, investigators, and administrators.

---

## B. Current Progress

| Milestone / Task | Status | Notes |
|---|:---:|---|
| **Phase 1: Initial Threat Feeds & Ingestion Schema** | **COMPLETE** | Ingestion of URLhaus (~73,485) and OpenPhish (300). Deduplicated URL storage. |
| **Phase 2: Database Migration & Schema Expansion** | **COMPLETE** | Added `roles`, `users`, `audit_log`, `crime_categories`, `incidents`, `indicators`, `incident_indicators`, `campaigns`, `incident_campaigns`, `state_ncrb_stats`. All 14 tables verified. |
| **Phase 2.1: Read-Only MySQL Account (`api_readonly`)** | **COMPLETE** | Created dedicated read-only account with `SELECT`-only privileges; write attempts fail with MySQL Error 1142. |
| **Phase 2.2: Initial Read-Only API Endpoints** | **COMPLETE** | Implemented `GET /`, `/health`, `/api/stats`, `/api/sources`, `/api/urls`, `/api/urls/{url_id}`, `/api/ingestion-runs`. |
| **Phase 3.1: Application Database Account (`cyber_app`)** | **COMPLETE** | Dedicated least-privilege account created with `SELECT` across all tables, plus `INSERT, UPDATE` restricted strictly to `incidents`, `indicators`, `incident_indicators`, `campaigns`, `incident_campaigns`, `audit_log`, `users`. (No `DELETE`, `DROP`, `ALTER`, or global privileges). |
| **Phase 3.2: SQLAlchemy 2.x Session & Models Setup** | **COMPLETE** | Configured connection pooling (`pool_size=10, max_overflow=20`), declarative models in `backend/models.py`, and `get_db_session` dependency with clean session closing. |
| **Phase 3.3: JWT Authentication (`POST /auth/login`)** | **COMPLETE** | Direct `bcrypt` password verification (Python 3.14 compatible), signed PyJWT token issuance, safe error responses (generic 401, 403 on disabled accounts), and audit logging. |
| **Phase 3.4: Role-Based Access Control (RBAC Dependencies)** | **COMPLETE** | `get_current_user`, `require_roles(['admin', 'investigator', 'analyst'])` with role case-normalization. |
| **Phase 3.5: Incident Management Endpoints (`GET`, `POST`, `PATCH`)** | **COMPLETE** | Pagination, filtering, text search, whitelisted sorting, Pydantic validation, atomic transaction handling, and mandatory audit log entries for creation and status transitions. |
| **Phase 3.6: Indicator Endpoint (`GET /indicators/{value}`)** | **COMPLETE** | Resolves indicators with linked incidents, categories, and campaigns. URL values with special characters safely escaped. |
| **Phase 3.7: Aggregated Analytics Endpoints (`/stats/*`)** | **COMPLETE** | SQL aggregate queries for `/stats/overview`, `/stats/by-category` (all 8 categories included even with 0 incidents), and `/stats/by-month` (zero-safe). |
| **Phase 3.8: Automated Test Suite & Cleanup Verification** | **COMPLETE** | 100% PASS on `tests/test_full_suite.py` across all 17 requirements; zero fabricated test records left in DB; baseline threat intelligence counts intact. |

* **Last successfully completed step:** Full automated integration test suite executed with dynamic port allocation and 100% PASS verification. Database verified clean with 0 test artifacts remaining.
* **Exact next step:** Deploy or start development server with `cd backend && source .venv/bin/activate && uvicorn main:app --reload` or `uvicorn backend.main:app --reload` from project root.

---

## C. Files and Changes

| File Path | Status | Purpose & Changes |
|---|:---:|---|
| `docs/ANTIGRAVITY_HANDOFF.md` | Updated | Persistent handoff report tracking project objectives, tasks, schema, and verification state. |
| `backend/database.py` | Complete | SQLAlchemy 2.x engine, connection pooling (`pool_size=10, max_overflow=20, pool_recycle=3600`), and `get_db_session` dependency with automatic rollback on error and session closing. Preserves legacy PyMySQL `get_db()` context manager. |
| `backend/models.py` | Complete | Declarative SQLAlchemy ORM models matching verified MySQL schema (`Role`, `User`, `AuditLog`, `CrimeCategory`, `Incident`, `Indicator`, `Campaign`, `IncidentIndicator`, `IncidentCampaign`, `ThreatSource`). |
| `backend/auth.py` | Complete | Native `bcrypt` verification (`hash_password`, `verify_password`), PyJWT token generation (`create_access_token`) & decoding, audit log helper (`record_audit_log`), `get_current_user`, and `require_roles`. |
| `backend/schemas.py` | Complete | Pydantic v2 schemas: `LoginRequest`, `TokenResponse`, `IncidentCreate`, `IncidentUpdateStatus`, `IncidentDetailResponse`, `IncidentListResponse`, `IndicatorDetailResponse`, `StatsOverviewResponse`, `CategoryStatItem`, `MonthlyStatItem`. |
| `backend/main.py` | Complete | Mounts `/auth/login`, `/incidents`, `/incidents/{id}`, `/incidents/{id}/status`, `/indicators/{value}`, `/stats/overview`, `/stats/by-category`, `/stats/by-month`, alongside legacy `/api/*` feeds. |
| `backend/create_admin.py` | Complete | Secure CLI utility to bootstrap initial Administrator account interactively (with hidden password entry) or via CLI flags. Validates against existing roles. |
| `tests/test_full_suite.py` | Complete | Automated end-to-end integration test suite. Uses dynamic port binding, outer `try...finally` teardown to purge test artifacts, and verifies baseline counts. |
| `backend/.env` | Complete | Contains `DB_*`, `API_DB_*`, `APP_DB_*`, `JWT_SECRET_KEY`, `JWT_ALGORITHM`, `JWT_EXPIRE_MINUTES`. Excluded via `.gitignore`. |
| `backend/.env.example` | Complete | Contains documented placeholder-only variables for all required settings. |
| `.gitignore` | Complete | Excludes `.env`, virtual environments (`.venv`), bytecode cache (`__pycache__`), and temporary test files. |
| `db/phase2_migration.sql` | Applied | Non-destructive schema migration adding 10 tables. Verified in MySQL. |
| `db/reference.sql` | Applied | Seed lookup records for roles (`Admin`, `Analyst`, `Investigator`, `Viewer`) and 8 crime categories (`it_act_section` left NULL). Verified in MySQL. |

---

## D. Database Status

* **Database Name:** `cyber_platform` (MySQL 9.7.1)
* **Active Tables (14 Total):**
  * Threat Intelligence: `threat_sources`, `threat_urls`, `url_source_records`, `ingestion_runs`.
  * Access Control: `roles`, `users`, `audit_log`.
  * Incident & Case Management: `crime_categories`, `incidents`, `indicators`, `incident_indicators`, `campaigns`, `incident_campaigns`, `state_ncrb_stats`.
* **Current Record Counts:**
  * `threat_urls`: **73,785** (Baseline verified intact)
  * `url_source_records` (`source_id = 1`, URLhaus): **73,485** (Baseline verified intact)
  * `url_source_records` (`source_id = 2`, OpenPhish): **300** (Baseline verified intact)
  * `threat_sources`: **2** (URLhaus, OpenPhish)
  * `roles`: **4** (`Admin`, `Analyst`, `Investigator`, `Viewer`)
  * `crime_categories`: **8**
  * `users`: **0** (All test users purged; ready for administrator creation via `backend/create_admin.py`)
  * `incidents`: **0** (All test incidents purged; clean production state)
  * `indicators`: **0**
  * `campaigns`: **0**
  * `audit_log`: **0** (Purged test events; ready for real operations)
* **Database Accounts:**
  * `root@localhost`: Full DBA / ETL credentials.
  * `api_readonly@localhost`: Strict `SELECT` permissions on `cyber_platform.*`.
  * `cyber_app@localhost`: Least-privilege account for authenticated app operations:
    ```sql
    GRANT SELECT ON cyber_platform.* TO 'cyber_app'@'localhost';
    GRANT INSERT, UPDATE ON cyber_platform.incidents TO 'cyber_app'@'localhost';
    GRANT INSERT, UPDATE ON cyber_platform.indicators TO 'cyber_app'@'localhost';
    GRANT INSERT, UPDATE ON cyber_platform.incident_indicators TO 'cyber_app'@'localhost';
    GRANT INSERT, UPDATE ON cyber_platform.campaigns TO 'cyber_app'@'localhost';
    GRANT INSERT, UPDATE ON cyber_platform.incident_campaigns TO 'cyber_app'@'localhost';
    GRANT INSERT, UPDATE ON cyber_platform.audit_log TO 'cyber_app'@'localhost';
    GRANT INSERT, UPDATE ON cyber_platform.users TO 'cyber_app'@'localhost';
    ```
    *Note: `cyber_app` has ZERO `DELETE`, `DROP`, `ALTER`, or global privileges.*

---

## E. API Implementation & Authorization Matrix

| Endpoint | Method | Allowed Roles | Description |
|---|:---:|:---:|---|
| `/` | `GET` | Public | Platform health & overview |
| `/health` | `GET` | Public | Database & API health check (returns 503 if DB disconnected) |
| `/api/stats` | `GET` | Public (Read-Only) | URL & feed ingestion summary |
| `/api/sources` | `GET` | Public (Read-Only) | Registered threat intelligence feeds |
| `/api/urls` | `GET` | Public (Read-Only) | Paginated threat URLs with filters |
| `/api/urls/{url_id}` | `GET` | Public (Read-Only) | Threat URL detail with source associations |
| `/api/ingestion-runs` | `GET` | Public (Read-Only) | Ingestion run history |
| `/auth/login` | `POST` | Public | JWT login with username & password; logs audit event (generic 401 on failure; 403 on inactive account) |
| `/incidents` | `GET` | Admin, Investigator, Analyst | Paginated incidents with filters (`status`, `severity`, `category_id`, `date_from`, `date_to`), text search, and whitelisted sorting |
| `/incidents/{id}` | `GET` | Admin, Investigator, Analyst | Incident details with linked indicators and campaigns |
| `/incidents` | `POST` | Admin, Investigator | Create incident with validation and audit log in transaction |
| `/incidents/{id}/status`| `PATCH` | Admin, Investigator | Update incident status with transition validation and audit log in transaction |
| `/indicators/{value}` | `GET` | Admin, Investigator, Analyst | Resolve indicator value/hash with linked incidents and campaigns |
| `/stats/overview` | `GET` | Admin, Investigator, Analyst | Incident, indicator, and campaign aggregates |
| `/stats/by-category` | `GET` | Admin, Investigator, Analyst | Incident counts grouped by category (includes categories with 0 incidents) |
| `/stats/by-month` | `GET` | Admin, Investigator, Analyst | Monthly incident trend aggregation (safe when incidents table is empty) |

---

## F. Configuration and Dependencies

### Required Environment Variable Names (`backend/.env`)
* `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` (ETL / Admin)
* `API_DB_HOST`, `API_DB_PORT`, `API_DB_NAME`, `API_DB_USER`, `API_DB_PASSWORD` (Read-only API account)
* `APP_DB_HOST`, `APP_DB_PORT`, `APP_DB_NAME`, `APP_DB_USER`, `APP_DB_PASSWORD` (App Read-Write account `cyber_app`)
* `JWT_SECRET_KEY`, `JWT_ALGORITHM`, `JWT_EXPIRE_MINUTES`

### Virtual Environment & Runtime
* Python 3.14 (`backend/.venv`)
* Installed libraries:
  * `fastapi` (0.133.0)
  * `uvicorn` (0.42.0)
  * `sqlalchemy` (2.0.46)
  * `pymysql` (1.1.2)
  * `bcrypt` (5.0.0)
  * `PyJWT` (2.11.0)
  * `python-dotenv` (1.2.2)
  * `pydantic` (2.12.5)

---

## G. Testing and Verification Results

The automated integration test suite (`tests/test_full_suite.py`) was executed against the active MySQL database `cyber_platform`.

### 1. Test Execution Command
```bash
backend/.venv/bin/python tests/test_full_suite.py
```

### 2. Complete Test Run Output
```text
======================================================================
CYBER PLATFORM AUTOMATED INTEGRATION & RBAC TEST SUITE
======================================================================
  [Setup] Test users provisioned: Admin, Investigator, Analyst, Viewer, Inactive.

  [Setup] Launching Uvicorn server on port 50462...

[Test 1 & 2] Checking Health & DB Connection:
  Health check response: {'status': 'healthy', 'database': 'connected', 'timestamp': '2026-10-16T17:56:14.932146'} -> PASS

[Test 3] Testing Authentication (/auth/login):
  Admin login -> PASS
  Investigator login -> PASS
  Analyst login -> PASS
  Viewer login -> PASS

[Test 4] Testing Invalid Credentials:
  Invalid credentials correctly returned 401 -> PASS

[Test 4b] Testing Deactivated Account:
  Deactivated account correctly returned 403 -> PASS

[Test 5] Testing Token Guarding:
  Missing / invalid token rejected with 401 -> PASS

[Test 6] Testing Role-Based Access Control (RBAC):
  Viewer accessing /incidents -> 403 Forbidden (PASS)
  Analyst accessing /incidents -> 200 OK (PASS)
  Analyst POST /incidents -> 403 Forbidden (PASS)

[Test 7] Testing Analytics on Empty Database:
  /stats/overview: {'total_incidents': 0, 'total_indicators': 0, 'total_campaigns': 0, 'incidents_by_status': {}, 'recent_activity': []}
  /stats/by-category: Returned all 8 categories with count 0
  /stats/by-month: Returned empty list cleanly: [] -> PASS

[Test 8] Testing Incident Creation & Linking (Investigator):
  Created Incident #3 (INC-20261016-FE99C5) with 1 indicator & 1 campaign -> PASS

[Test 9] Testing Incident Details Retrieval:
  Incident #3 retrieved with Category: 'Phishing' -> PASS

[Test 10] Testing Status Transition:
  Incident status transitioned to UNDER_INVESTIGATION -> PASS

[Test 11] Testing Indicator Lookup by Value:
  Indicator 'darkwave-phish.net' resolved with linked incident -> PASS

[Test 12] Testing SQL Injection Immunity:
  SQL injection search parameter handled safely (returned 0 records) -> PASS

[Test 13] Testing Transaction Rollback on Invalid Category:
  Invalid foreign key rejected with 400 Bad Request -> PASS

[Test 14] Verifying Audit Log Records in Database:
  Recorded actions in audit_log: ['INCIDENT_STATUS_CHANGE', 'INCIDENT_CREATE', 'LOGIN_BLOCKED_INACTIVE', 'LOGIN_FAILED', 'LOGIN_FAILED', 'LOGIN_SUCCESS', 'LOGIN_SUCCESS', 'LOGIN_SUCCESS', 'LOGIN_SUCCESS']
  All required audit actions verified -> PASS

[Test 15] Verifying Public Threat Feed Endpoints:
  Public threat feed endpoints operational (Total URLs: 73,785) -> PASS

  [Teardown] Uvicorn server stopped.

[Teardown] Cleaning Up Test Artifacts:
  All test incidents, test indicators, test campaigns, and test users purged.

[Final Baseline Check]
  threat_urls:          73,785 (Baseline: 73,785) -> PASS
  URLhaus associations: 73,485 (Baseline: 73,485) -> PASS
  OpenPhish:            300 (Baseline: 300) -> PASS
  incidents count:      0 (Expected: 0) -> PASS
  users count:          0 (Expected: 0) -> PASS

======================================================================
ALL TESTS COMPLETED WITH 100% SUCCESS — DATABASE CLEAN AND INTACT
======================================================================
```

### 3. Detailed Per-Test Verification Matrix

| Test ID | Test Item / Action | Status | Expected Result | Actual Result | Cause & Proposed Fix |
|---|---|:---:|---|---|---|
| **Test 1** | Application Startup & Port Binding | **PASS** | Uvicorn binds socket and responds on HTTP | Server started on dynamic port 50462 and accepted requests | None; fully operational |
| **Test 2** | DB Connection Health (`GET /health`) | **PASS** | HTTP 200 with `database: "connected"` | HTTP 200 `{'status': 'healthy', 'database': 'connected'}` | None; fully operational |
| **Test 3** | Valid JWT Login (`POST /auth/login`) | **PASS** | HTTP 200 with signed JWT for each valid role | HTTP 200 for Admin, Investigator, Analyst, Viewer with valid tokens | None; fully operational |
| **Test 4** | Invalid Login Handling | **PASS** | HTTP 401 without revealing username existence | HTTP 401 `{"detail": "Invalid credentials"}` | None; fully operational |
| **Test 4b** | Deactivated User Handling | **PASS** | HTTP 403 for inactive user | HTTP 403 `{"detail": "Account is deactivated"}` | None; fully operational |
| **Test 5** | Token Guarding & Malformed Tokens | **PASS** | HTTP 401 for missing/invalid Bearer tokens | HTTP 401 Unauthorized across protected endpoints | None; fully operational |
| **Test 6a**| Unauthorized Role Endpoint Access | **PASS** | HTTP 403 Forbidden for Viewer accessing `/incidents` | HTTP 403 `{"detail": "Operation not permitted"}` | None; fully operational |
| **Test 6b**| Authorized Role Endpoint Access | **PASS** | HTTP 200 OK for Analyst accessing `GET /incidents` | HTTP 200 OK with paginated list | None; fully operational |
| **Test 6c**| Unauthorized Incident Mutation | **PASS** | HTTP 403 Forbidden for Analyst `POST /incidents` | HTTP 403 `{"detail": "Operation not permitted"}` | None; fully operational |
| **Test 7a**| Empty-State Overview Analytics | **PASS** | HTTP 200 with 0 counts (no errors) | HTTP 200 `{'total_incidents': 0, 'total_indicators': 0, ...}` | None; fully operational |
| **Test 7b**| Empty-State Category Analytics | **PASS** | HTTP 200 returning all 8 categories with 0 count | HTTP 200 with 8 categories, each with `incident_count: 0` | None; fully operational |
| **Test 7c**| Empty-State Monthly Trends | **PASS** | HTTP 200 returning empty list `[]` | HTTP 200 `[]` without SQL error | None; fully operational |
| **Test 8** | Incident Creation & Linking | **PASS** | HTTP 201 with generated incident number & links | HTTP 201 `INC-20261016-FE99C5` with 1 indicator & 1 campaign | None; fully operational |
| **Test 9** | Incident Details Retrieval | **PASS** | HTTP 200 with joined category, indicators, campaigns | HTTP 200 with Category 'Phishing', 1 indicator, 1 campaign | None; fully operational |
| **Test 10**| Status Mutation (`PATCH /status`) | **PASS** | HTTP 200 updating state with audit logging | HTTP 200 transitioned from `NEW` to `UNDER_INVESTIGATION` | None; fully operational |
| **Test 11**| Indicator Lookup (`GET /indicators/{val}`)| **PASS** | HTTP 200 with linked incidents | HTTP 200 for `'darkwave-phish.net'` with linked incident | None; fully operational |
| **Test 12**| SQL Injection Immunity | **PASS** | Parameterized query safely returns 0 matches | HTTP 200 `{"items": [], "total": 0}` with no SQL errors | None; fully operational |
| **Test 13**| Transaction Rollback on Failure | **PASS** | HTTP 400 on invalid category FK; no partial write | HTTP 400 Bad Request; zero records inserted | None; fully operational |
| **Test 14**| Audit Log Verification | **PASS** | Records in `audit_log` for login & incident actions | Actions verified: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGIN_BLOCKED_INACTIVE`, `INCIDENT_CREATE`, `INCIDENT_STATUS_CHANGE` | None; fully operational |
| **Test 15**| Public Threat Feed Retention | **PASS** | Public endpoints `/api/*` functional | HTTP 200 `/api/stats` (73,785 URLs) and `/api/urls` | None; fully operational |
| **Test 16**| Zero Residual Test Pollution | **PASS** | 0 test records in `incidents`, `users`, `audit_log` | Verified 0 records in `users`, `incidents`, `audit_log`, `indicators`, `campaigns` | None; fully operational |
| **Test 17**| Threat Intelligence Counts Intact | **PASS** | Baseline URL counts exactly matched | `threat_urls`: 73,785; URLhaus: 73,485; OpenPhish: 300 | None; fully operational |

### 4. Database Cleanliness & Baseline Data Verification (Post-Test Queries)

Direct MySQL verification run immediately after test suite execution:

```text
--- DATABASE TABLE RECORD COUNTS ---
threat_sources           : 2
threat_urls              : 73,785
url_source_records       : 73,785
ingestion_runs           : 6
roles                    : 4
users                    : 0
audit_log                : 0
crime_categories         : 8
incidents                : 0
indicators               : 0
incident_indicators      : 0
campaigns                : 0
incident_campaigns       : 0
state_ncrb_stats         : 0

--- URLHAUS & OPENPHISH COUNTS ---
URLhaus (source_id = 1)  : 73,485 (Exact baseline match)
OpenPhish (source_id = 2): 300    (Exact baseline match)
```

### 5. API Database Accounts Privilege Verification (`SHOW GRANTS`)

Verified via live MySQL query:

#### `api_readonly@localhost`:
```sql
GRANT USAGE ON *.* TO `api_readonly`@`localhost`
GRANT SELECT ON `cyber_platform`.* TO `api_readonly`@`localhost`
```
*Verification: Read-only access confirmed. Any `INSERT`, `UPDATE`, or `DELETE` attempt fails with MySQL Error 1142.*

#### `cyber_app@localhost`:
```sql
GRANT USAGE ON *.* TO `cyber_app`@`localhost`
GRANT SELECT ON `cyber_platform`.* TO `cyber_app`@`localhost`
GRANT INSERT, UPDATE ON `cyber_platform`.`audit_log` TO `cyber_app`@`localhost`
GRANT INSERT, UPDATE ON `cyber_platform`.`campaigns` TO `cyber_app`@`localhost`
GRANT INSERT, UPDATE ON `cyber_platform`.`incident_campaigns` TO `cyber_app`@`localhost`
GRANT INSERT, UPDATE ON `cyber_platform`.`incident_indicators` TO `cyber_app`@`localhost`
GRANT INSERT, UPDATE ON `cyber_platform`.`incidents` TO `cyber_app`@`localhost`
GRANT INSERT, UPDATE ON `cyber_platform`.`indicators` TO `cyber_app`@`localhost`
GRANT INSERT, UPDATE ON `cyber_platform`.`users` TO `cyber_app`@`localhost`
```
*Verification: Least-privilege model confirmed. `cyber_app` has zero `DELETE`, `DROP`, `ALTER`, or administrative privileges.*

---

## H. Remaining Work Checklist

- [x] Create least-privilege MySQL user `cyber_app` and grant required table privileges.
- [x] Build SQLAlchemy 2.x models in `backend/models.py`.
- [x] Implement database session provider and engine pooling in `backend/database.py`.
- [x] Build auth module in `backend/auth.py` using native `bcrypt` and `PyJWT`.
- [x] Implement Pydantic validation schemas in `backend/schemas.py`.
- [x] Create CLI utility `backend/create_admin.py` for bootstrapping initial admin user.
- [x] Implement `/auth/login`, `/incidents`, `/indicators`, and `/stats` routers in `backend/main.py`.
- [x] Execute automated tests for all endpoints, RBAC matrix, and audit logging.
- [x] Clean up all test records so real database state has zero test pollution.
- [x] Verify startup commands from both `backend/` and project root.
- [ ] *(Optional Future Phase)* Build frontend web application / UI dashboard consuming these API endpoints.
- [ ] *(Optional Future Phase)* Integrate NCRB historical cybercrime statistics pipeline (`state_ncrb_stats`).

---

## I. Exact Resume Instructions

If a new Antigravity session starts or resumes:
1. **Read this file first:** `docs/ANTIGRAVITY_HANDOFF.md`.
2. Inspect Git status: `git status -s`.
3. Activate virtual environment: `source backend/.venv/bin/activate`.
4. To create the first production Administrator user, run:
   ```bash
   python backend/create_admin.py
   ```
5. To launch the backend server:
   ```bash
   cd ~/Documents/cyber-platform/backend
   source .venv/bin/activate
   uvicorn main:app --reload
   ```
   Or from the project root:
   ```bash
   uvicorn backend.main:app --reload
   ```
6. Visit Swagger documentation at: `http://127.0.0.1:8000/docs`.
