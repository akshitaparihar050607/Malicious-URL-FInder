-- =====================================================================
-- Phase 4: Community Malicious URL Submissions
-- Adds the 'User Reported' source and grants cyber_app write access
-- to threat_urls, threat_sources, and url_source_records.
-- =====================================================================

USE cyber_platform;

INSERT IGNORE INTO threat_sources (source_name, source_type, source_url)
VALUES ('User Reported', 'COMMUNITY_URL', 'local://community-submissions');

GRANT INSERT, UPDATE ON cyber_platform.threat_urls TO 'cyber_app'@'localhost';
GRANT INSERT, UPDATE ON cyber_platform.url_source_records TO 'cyber_app'@'localhost';
GRANT INSERT, UPDATE ON cyber_platform.threat_sources TO 'cyber_app'@'localhost';
FLUSH PRIVILEGES;
