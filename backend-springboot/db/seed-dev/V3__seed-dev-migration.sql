-- V3__seed-dev-migration.sql — dev-only seed data
-- Run ONLY with Spring profile "dev": -Dspring.profiles.active=dev
-- This migrates the 13 sample log events from hardcoded runtime into the DB
-- so the frontend can load them on first login instead of hardcoding them.
-- Do NOT reuse V1 or V2 migration numbers; keep them strictly additive.

-- --------------------------------------------------------
-- 1. Insert the 13 sample log events into log_events
-- --------------------------------------------------------
-- SQL injection event 1 (OR 1=1 tautology)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-sqli-001', '2026-07-31T10:15:30Z', '185.220.101.5', 'POST',
        '/api/v1/auth/login', 403, 'BLOCKED', 'SQLi', 'CRITICAL', 98,
        'T1190', NULL);

-- SQL injection event 2 (UNION SELECT)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-sqli-002', '2026-07-31T10:15:36Z', '185.220.101.5', 'GET',
        '/api/v1/users/search', 403, 'BLOCKED', 'SQLi', 'CRITICAL', 100,
        'T1190', NULL);

-- SQL injection event 3 (Blind / Time-based)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-sqli-003', '2026-07-31T10:15:42Z', '185.220.101.5', 'GET',
        '/api/v1/products/item', 403, 'BLOCKED', 'SQLi', 'CRITICAL', 95,
        'T1190', NULL);

-- XSS event 1 (script tag)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-xss-001', '2026-07-31T10:15:48Z', '103.251.167.12', 'POST',
        '/api/v1/comments', 403, 'BLOCKED', 'XSS', 'CRITICAL', 92,
        'T1059.007', NULL);

-- XSS event 2 (SVG onload)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-xss-002', '2026-07-31T10:15:54Z', '103.251.167.12', 'GET',
        '/profile/avatar', 403, 'BLOCKED', 'XSS', 'HIGH', 88,
        'T1059.007', NULL);

-- Path Traversal event 1 (/etc/passwd)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-lfi-001', '2026-07-31T10:16:00Z', '45.154.255.88', 'GET',
        '/download/report', 403, 'BLOCKED', 'Path Traversal', 'CRITICAL', 96,
        'T1083', NULL);

-- Path Traversal event 2 (win.ini)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-lfi-002', '2026-07-31T10:16:06Z', '45.154.255.88', 'GET',
        '/view', 403, 'BLOCKED', 'Path Traversal', 'CRITICAL', 94,
        'T1083', NULL);

-- SSRF event (IMDS metadata)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-ssrf-001', '2026-07-31T10:16:12Z', '198.51.100.42', 'POST',
        '/api/v1/webhook/register', 403, 'BLOCKED', 'SSRF', 'CRITICAL', 99,
        'T1190', NULL);

-- Command Injection event (; cat /etc/passwd)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-rce-001', '2026-07-31T10:16:18Z', '91.240.118.172', 'POST',
        '/api/v1/network/ping', 403, 'BLOCKED', 'Command Injection', 'CRITICAL', 100,
        'T1059.004', NULL);

-- Scanner event (sqlmap UA)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-bot-001', '2026-07-31T10:16:24Z', '194.26.29.110', 'GET',
        '/wp-admin/setup-config.php', 403, 'BLOCKED', 'Scanner / Bot', 'HIGH', 82,
        'T1595.002', NULL);

-- Benign event (legitimate request)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-benign-001', '2026-07-31T10:16:30Z', '72.14.201.2', 'GET',
        '/api/v1/products', 200, 'ALLOWED', 'Benign', 'BENIGN', 0,
        NULL, NULL);

-- Benign event 2 (checkout)
INSERT INTO log_events (id, timestamp, client_ip, http_method, uri, status_code, waf_action,
                        attack_category, severity, risk_score, mitre_technique,
                        ingestion_session_id)
VALUES ('evt-benign-002', '2026-07-31T10:16:36Z', '72.14.201.2', 'POST',
        '/api/v1/cart/checkout', 200, 'ALLOWED', 'Benign', 'BENIGN', 0,
        NULL, NULL);

-- ------------------------------------------------------------------
-- 2. Upsert the 6 corresponding IP threat profiles (status derived from events)
-- ------------------------------------------------------------------
-- 185.220.101.5: 3 SQLi events → ACTIVE_ATTACKER
INSERT INTO ip_threat_profiles (ip, country, country_code, city, isp, asn,
                                risk_score, total_requests, blocked_requests,
                                attack_count, status)
VALUES ('185.220.101.5', 'Germany', 'DE', 'Frankfurt', 'M247 Ltd', 'AS202425',
        100, 3, 3, 3, 'ACTIVE_ATTACKER');

-- 103.251.167.12: 2 XSS events → INVESTIGATING
INSERT INTO ip_threat_profiles (ip, country, country_code, city, isp, asn,
                                risk_score, total_requests, blocked_requests,
                                attack_count, status)
VALUES ('103.251.167.12', 'Vietnam', 'VN', 'Hanoi', 'Viettel Group', 'AS7552',
        96, 2, 2, 2, 'INVESTIGATING');

-- 45.154.255.88: 2 Path Traversal events → ACTIVE_ATTACKER
INSERT INTO ip_threat_profiles (ip, country, country_code, city, isp, asn,
                                risk_score, total_requests, blocked_requests,
                                attack_count, status)
VALUES ('45.154.255.88', 'Russia', 'RU', 'Moscow', 'Chudonet LLC', 'AS200000',
        100, 2, 2, 2, 'ACTIVE_ATTACKER');

-- 198.51.100.42: 1 SSRF event → BLOCKED
INSERT INTO ip_threat_profiles (ip, country, country_code, city, isp, asn,
                                risk_score, total_requests, blocked_requests,
                                attack_count, status)
VALUES ('198.51.100.42', 'United States', 'US', 'Ashburn', 'Amazon.com Inc.', 'AS16509',
        100, 1, 1, 1, 'BLOCKED');

-- 91.240.118.172: 1 RCE event → BLOCKED
INSERT INTO ip_threat_profiles (ip, country, country_code, city, isp, asn,
                                risk_score, total_requests, blocked_requests,
                                attack_count, status)
VALUES ('91.240.118.172', 'Netherlands', 'NL', 'Amsterdam', 'Hostinger International', 'AS47583',
        100, 2, 1, 1, 'BLOCKED');

-- 194.26.29.110: 2 Scanner events → INVESTIGATING
INSERT INTO ip_threat_profiles (ip, country, country_code, city, isp, asn,
                                risk_score, total_requests, blocked_requests,
                                attack_count, status)
VALUES ('194.26.29.110', 'China', 'CN', 'Beijing', 'CHINANET-BACKBONE', 'AS4134',
        86, 2, 2, 2, 'INVESTIGATING');