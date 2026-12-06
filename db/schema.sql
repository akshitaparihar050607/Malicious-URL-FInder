USE cyber_platform;

CREATE TABLE IF NOT EXISTS threat_sources (
    source_id TINYINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    source_name VARCHAR(50) NOT NULL UNIQUE,
    source_type VARCHAR(30) NOT NULL,
    source_url VARCHAR(500) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS threat_urls (
    url_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    url TEXT NOT NULL,
    url_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
    first_seen DATETIME NULL,
    last_seen DATETIME NULL,
    current_status VARCHAR(30) NULL,
    threat_type VARCHAR(100) NULL,
    tags TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_threat_type (threat_type),
    INDEX idx_current_status (current_status),
    INDEX idx_first_seen (first_seen)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS url_source_records (
    record_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    url_id BIGINT UNSIGNED NOT NULL,
    source_id TINYINT UNSIGNED NOT NULL,
    source_record_id VARCHAR(100) NULL,
    source_status VARCHAR(30) NULL,
    source_last_seen DATETIME NULL,
    reporter VARCHAR(255) NULL,
    source_tags TEXT NULL,
    imported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_url_source_record (url_id, source_id),
    CONSTRAINT fk_record_url
        FOREIGN KEY (url_id) REFERENCES threat_urls(url_id),
    CONSTRAINT fk_record_source
        FOREIGN KEY (source_id) REFERENCES threat_sources(source_id),
    INDEX idx_source_record_id (source_record_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS ingestion_runs (
    run_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    source_id TINYINT UNSIGNED NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at DATETIME NULL,
    records_read BIGINT UNSIGNED NOT NULL DEFAULT 0,
    records_inserted BIGINT UNSIGNED NOT NULL DEFAULT 0,
    records_updated BIGINT UNSIGNED NOT NULL DEFAULT 0,
    status ENUM('RUNNING', 'SUCCESS', 'FAILED') NOT NULL DEFAULT 'RUNNING',
    error_message TEXT NULL,
    CONSTRAINT fk_ingestion_source
        FOREIGN KEY (source_id) REFERENCES threat_sources(source_id),
    INDEX idx_ingestion_source_status (source_id, status)
) ENGINE=InnoDB;
