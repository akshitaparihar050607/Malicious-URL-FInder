-- Phase 3: hosting-country lookup for threat URLs whose host is a raw IPv4 address.
-- Run once with the root account:  mysql -u root -p cyber_platform < db/phase3_geo.sql

USE cyber_platform;

CREATE TABLE IF NOT EXISTS url_geo (
    url_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL,
    country_code CHAR(2) NULL,           -- NULL when the IP is not covered by the lookup file
    geo_source VARCHAR(100) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT fk_geo_url
        FOREIGN KEY (url_id) REFERENCES threat_urls(url_id)
        ON DELETE CASCADE,
    INDEX idx_geo_country (country_code)
) ENGINE=InnoDB;
