-- =====================================================================
-- Phase 2 Database Migration for Cybercrime Intelligence Platform
-- Preserves existing tables: threat_sources, threat_urls, 
-- url_source_records, and ingestion_runs.
-- =====================================================================

USE cyber_platform;

-- ---------------------------------------------------------------------
-- 1. Access Control: Roles
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roles (
    role_id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    role_name VARCHAR(50) NOT NULL UNIQUE,
    description VARCHAR(255) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 2. User Accounts
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role_id INT UNSIGNED NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_users_role
        FOREIGN KEY (role_id) REFERENCES roles(role_id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    INDEX idx_users_username (username),
    INDEX idx_users_email (email)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 3. Audit Logging
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NULL,
    action VARCHAR(100) NOT NULL,
    entity_type VARCHAR(100) NULL,
    entity_id VARCHAR(100) NULL,
    details JSON NULL,
    ip_address VARCHAR(45) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_user
        FOREIGN KEY (user_id) REFERENCES users(user_id)
        ON UPDATE CASCADE ON DELETE SET NULL,
    INDEX idx_audit_user_action (user_id, action),
    INDEX idx_audit_created_at (created_at)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 4. Crime Categories
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS crime_categories (
    category_id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    category_name VARCHAR(100) NOT NULL UNIQUE,
    description TEXT NULL,
    it_act_section VARCHAR(100) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 5. Incident Management
-- References existing threat_sources(source_id) with matching TINYINT UNSIGNED
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incidents (
    incident_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    incident_ref VARCHAR(50) NOT NULL UNIQUE,
    title VARCHAR(255) NOT NULL,
    description TEXT NULL,
    category_id INT UNSIGNED NOT NULL,
    source_id TINYINT UNSIGNED NULL,
    incident_date DATETIME NULL,
    state_name VARCHAR(100) NULL,
    district_name VARCHAR(100) NULL,
    financial_loss DECIMAL(15, 2) NULL,
    severity VARCHAR(20) NOT NULL,
    status VARCHAR(30) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_incidents_category
        FOREIGN KEY (category_id) REFERENCES crime_categories(category_id)
        ON UPDATE CASCADE ON DELETE RESTRICT,
    CONSTRAINT fk_incidents_source
        FOREIGN KEY (source_id) REFERENCES threat_sources(source_id)
        ON UPDATE CASCADE ON DELETE SET NULL,
    INDEX idx_incidents_severity_status (severity, status),
    INDEX idx_incidents_date (incident_date),
    INDEX idx_incidents_location (state_name, district_name)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 6. Indicators of Compromise (IoCs)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS indicators (
    indicator_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    indicator_type VARCHAR(30) NOT NULL,
    indicator_value TEXT NOT NULL,
    indicator_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL UNIQUE,
    first_seen DATETIME NULL,
    last_seen DATETIME NULL,
    status VARCHAR(30) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_indicator_type (indicator_type),
    INDEX idx_indicator_status (status)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 7. Incident-to-Indicator Mapping (Many-to-Many)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incident_indicators (
    incident_id BIGINT UNSIGNED NOT NULL,
    indicator_id BIGINT UNSIGNED NOT NULL,
    relationship_type VARCHAR(50) NULL,
    confidence DECIMAL(5, 2) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (incident_id, indicator_id),
    CONSTRAINT fk_ii_incident
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT fk_ii_indicator
        FOREIGN KEY (indicator_id) REFERENCES indicators(indicator_id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    INDEX idx_ii_indicator (indicator_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 8. Threat Campaigns
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS campaigns (
    campaign_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    campaign_name VARCHAR(255) NOT NULL UNIQUE,
    description TEXT NULL,
    first_seen DATETIME NULL,
    last_seen DATETIME NULL,
    threat_actor VARCHAR(255) NULL,
    status VARCHAR(30) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_campaigns_status (status),
    INDEX idx_campaigns_threat_actor (threat_actor)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 9. Incident-to-Campaign Mapping (Many-to-Many)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incident_campaigns (
    incident_id BIGINT UNSIGNED NOT NULL,
    campaign_id BIGINT UNSIGNED NOT NULL,
    relationship_notes TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (incident_id, campaign_id),
    CONSTRAINT fk_ic_incident
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    CONSTRAINT fk_ic_campaign
        FOREIGN KEY (campaign_id) REFERENCES campaigns(campaign_id)
        ON UPDATE CASCADE ON DELETE CASCADE,
    INDEX idx_ic_campaign (campaign_id)
) ENGINE=InnoDB;

-- ---------------------------------------------------------------------
-- 10. State NCRB Statistics
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS state_ncrb_stats (
    stat_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    state_name VARCHAR(100) NOT NULL,
    report_year INT NOT NULL,
    crime_category_id INT UNSIGNED NULL,
    reported_cases INT NOT NULL DEFAULT 0,
    source_note VARCHAR(500) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ncrb_crime_category
        FOREIGN KEY (crime_category_id) REFERENCES crime_categories(category_id)
        ON UPDATE CASCADE ON DELETE SET NULL,
    UNIQUE KEY uq_state_year_category (state_name, report_year, crime_category_id),
    INDEX idx_ncrb_state_year (state_name, report_year)
) ENGINE=InnoDB;
