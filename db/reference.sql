-- =====================================================================
-- Reference Seed Data for Cybercrime Intelligence Platform
-- Contains initial lookup data for roles, crime categories, and feed sources.
-- Safe to execute: uses INSERT IGNORE to avoid duplicate key errors.
-- =====================================================================

USE cyber_platform;

-- ---------------------------------------------------------------------
-- 1. Default Roles
-- ---------------------------------------------------------------------
INSERT IGNORE INTO roles (role_name, description) VALUES
    ('Admin', 'System administrator with full access to configuration, users, and audit records.'),
    ('Analyst', 'Threat intelligence analyst with permissions to triage feeds, indicators, and incidents.'),
    ('Investigator', 'Case investigator managing incident lifecycles, evidence, and campaign associations.'),
    ('Viewer', 'Read-only access to dashboards, reports, and aggregated metrics.');

-- ---------------------------------------------------------------------
-- 2. Initial Threat Intelligence Sources
-- Matches feeds documented in docs/sources.md
-- ---------------------------------------------------------------------
INSERT IGNORE INTO threat_sources (source_name, source_type, source_url) VALUES
    ('URLhaus', 'MALWARE_URL', 'https://urlhaus.abuse.ch/api/'),
    ('OpenPhish', 'PHISHING_URL', 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt');

-- ---------------------------------------------------------------------
-- 3. Initial Cybercrime Categories
-- Note: it_act_section is left NULL to avoid inventing unverified legal citations.
-- ---------------------------------------------------------------------
INSERT IGNORE INTO crime_categories (category_name, description, it_act_section) VALUES
    (
        'Phishing',
        'Deceptive attempts to steal sensitive credentials, financial details, or personal data via fraudulent communications.',
        NULL
    ),
    (
        'Malware Distribution',
        'Infiltration, hosting, or dissemination of malicious software payloads (trojans, droppers, info-stealers, bots).',
        NULL
    ),
    (
        'Ransomware & Extortion',
        'Malicious encryption or exfiltration of digital assets accompanied by financial extortion demands.',
        NULL
    ),
    (
        'Financial Fraud',
        'Online banking fraud, payment card compromise, UPI/wallet scams, and unauthorized fund diversions.',
        NULL
    ),
    (
        'Identity Theft & Impersonation',
        'Unauthorized acquisition and fraudulent use of personal identifying information or social account takeover.',
        NULL
    ),
    (
        'Unauthorized System Access',
        'Unauthorized entry, privilege escalation, brute-forcing, or credential stuffing targeting network systems.',
        NULL
    ),
    (
        'Denial of Service (DoS/DDoS)',
        'Deliberate disruption of network or application service availability through traffic floods or resource exhaustion.',
        NULL
    ),
    (
        'Data Breach & Exfiltration',
        'Unauthorized access leading to the extraction, leakage, or exposure of confidential or protected records.',
        NULL
    );
