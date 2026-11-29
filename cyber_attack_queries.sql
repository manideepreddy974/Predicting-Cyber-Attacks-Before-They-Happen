-- =============================================================================
-- cyber_attack_queries.sql
-- =============================================================================
-- Project  : Cybersecurity Attack Prediction Analysis
-- Dataset  : cyber_attack_transformed_data  (600 rows, 37 columns)
-- Period   : January 2026
-- Database : Compatible with SQLite / MySQL / PostgreSQL / SQL Server
--            (Boolean columns stored as TEXT 'True'/'False' or INTEGER 0/1)
--
-- Sections
--   1. Total Attacks
--   2. Attacks Within 24 Hours
--   3. Failed Login Attempts
--   4. No-Attack Records
--   5. Types of Cyber Attacks
--   6. Supporting / Combined Analysis
-- =============================================================================


-- =============================================================================
-- SECTION 1 — TOTAL ATTACKS
-- =============================================================================

-- 1.1  Count of all cyber attack records
SELECT
    COUNT(*)                                        AS total_attacks
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None';
-- Result: 271


-- 1.2  Total records vs attack records vs no-attack records side by side
SELECT
    COUNT(*)                                                                AS total_records,
    SUM(CASE WHEN attack_type <> 'None' THEN 1 ELSE 0 END)                 AS total_attacks,
    SUM(CASE WHEN attack_type  = 'None' THEN 1 ELSE 0 END)                 AS no_attack_records,
    ROUND(
        SUM(CASE WHEN attack_type <> 'None' THEN 1 ELSE 0 END) * 100.0
        / COUNT(*), 2)                                                      AS attack_rate_pct,
    ROUND(
        SUM(CASE WHEN attack_type  = 'None' THEN 1 ELSE 0 END) * 100.0
        / COUNT(*), 2)                                                      AS no_attack_rate_pct
FROM  cyber_attack_transformed_data;
-- Result: 600 | 271 | 329 | 45.17 | 54.83


-- 1.3  Attack records with source IP, type, and timestamp
SELECT
    record_id,
    timestamp,
    source_ip,
    destination_ip,
    protocol,
    attack_type,
    threat_intelligence_score,
    geo_ip_risk_score
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None'
ORDER BY timestamp;


-- =============================================================================
-- SECTION 2 — ATTACKS WITHIN 24 HOURS
-- =============================================================================

-- 2.1  Count of attacks flagged as within 24 hours
SELECT
    COUNT(*) AS attacks_within_24h
FROM  cyber_attack_transformed_data
WHERE attack_within_24h = 'True';
-- Result: 271


-- 2.2  Within-24h vs after-24h breakdown
SELECT
    SUM(CASE WHEN attack_within_24h = 'True'  THEN 1 ELSE 0 END)   AS within_24h,
    SUM(CASE WHEN attack_within_24h = 'False' THEN 1 ELSE 0 END)   AS after_24h,
    COUNT(*)                                                        AS total_attack_records,
    ROUND(
        SUM(CASE WHEN attack_within_24h = 'True' THEN 1 ELSE 0 END)
        * 100.0 / COUNT(*), 2)                                      AS within_24h_pct
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None';
-- Result: within_24h=271 | after_24h=0 | total=271 | 100.00%
-- Note : All 271 attack records have attack_within_24h = True.
--        attack_within_24h is the ML target label; it is 100% aligned with attack_type.


-- 2.3  Within-24h rate as percentage of ALL records (not just attacks)
SELECT
    ROUND(
        SUM(CASE WHEN attack_within_24h = 'True' THEN 1 ELSE 0 END)
        * 100.0 / (SELECT COUNT(*) FROM cyber_attack_transformed_data), 2)
        AS within_24h_pct_of_total
FROM  cyber_attack_transformed_data;
-- Result: 45.17%


-- 2.4  Within-24h attacks by attack type
SELECT
    attack_type,
    COUNT(*)                                                            AS within_24h_count,
    ROUND(COUNT(*) * 100.0 /
        (SELECT COUNT(*) FROM cyber_attack_transformed_data
         WHERE attack_within_24h = 'True'), 2)                          AS pct_of_within_24h
FROM  cyber_attack_transformed_data
WHERE attack_within_24h = 'True'
  AND attack_type <> 'None'
GROUP BY attack_type
ORDER BY within_24h_count DESC;


-- =============================================================================
-- SECTION 3 — FAILED LOGIN ATTEMPTS
-- =============================================================================

-- 3.1  Total failed login attempts across all records
SELECT
    SUM(failed_login_attempts)   AS total_failed_logins
FROM  cyber_attack_transformed_data;
-- Result: 808


-- 3.2  Full failed-login statistics in one query
SELECT
    SUM(failed_login_attempts)                                              AS total_failed_logins,
    COUNT(CASE WHEN failed_login_attempts > 0  THEN 1 END)                 AS records_any_failed,
    COUNT(CASE WHEN failed_login_attempts > 1  THEN 1 END)                 AS records_repeated_failed,
    COUNT(CASE WHEN failed_login_attempts >= 5 THEN 1 END)                 AS records_high_failed,
    ROUND(AVG(CAST(failed_login_attempts AS FLOAT)), 3)                     AS avg_failed_per_record,
    MAX(failed_login_attempts)                                              AS max_failed_logins,
    COUNT(CASE WHEN authentication_failure_rate > 0.5 THEN 1 END)          AS high_auth_failure_rate,
    COUNT(CASE WHEN login_behavior_deviation > 2.0   THEN 1 END)           AS high_login_deviation
FROM  cyber_attack_transformed_data;
-- Results: 808 | 439 | 227 | 25 | avg~1.35 | max=6 | 48 | 44


-- 3.3  Failed login distribution (frequency by count)
SELECT
    failed_login_attempts,
    COUNT(*)                                                                AS frequency,
    ROUND(COUNT(*) * 100.0 / (SELECT COUNT(*) FROM cyber_attack_transformed_data), 2)
                                                                            AS pct_of_total
FROM  cyber_attack_transformed_data
GROUP BY failed_login_attempts
ORDER BY failed_login_attempts;


-- 3.4  Suspicious login behaviour: high failed logins + off-hours + attack
SELECT
    record_id,
    source_ip,
    destination_ip,
    failed_login_attempts,
    authentication_failure_rate,
    off_hours_activity,
    attack_type,
    threat_intelligence_score
FROM  cyber_attack_transformed_data
WHERE failed_login_attempts >= 3
  AND off_hours_activity = 'True'
  AND attack_type <> 'None'
ORDER BY failed_login_attempts DESC, threat_intelligence_score DESC;


-- 3.5  Failed logins cross-tabulated with attack type
SELECT
    attack_type,
    COUNT(*)                                            AS record_count,
    SUM(failed_login_attempts)                          AS total_failed_logins,
    ROUND(AVG(CAST(failed_login_attempts AS FLOAT)), 2) AS avg_failed_logins,
    MAX(failed_login_attempts)                          AS max_failed_logins
FROM  cyber_attack_transformed_data
GROUP BY attack_type
ORDER BY total_failed_logins DESC;


-- 3.6  High-risk auth: failed logins >= 3 AND auth failure rate > 0.5
SELECT
    record_id,
    source_ip,
    failed_login_attempts,
    authentication_failure_rate,
    login_behavior_deviation,
    new_device_login,
    attack_type
FROM  cyber_attack_transformed_data
WHERE failed_login_attempts >= 3
  AND authentication_failure_rate > 0.5
ORDER BY failed_login_attempts DESC;


-- =============================================================================
-- SECTION 4 — NO-ATTACK RECORDS
-- =============================================================================

-- 4.1  Count of records with no cyber attack
SELECT
    COUNT(*) AS no_attack_records
FROM  cyber_attack_transformed_data
WHERE attack_type = 'None';
-- Result: 329


-- 4.2  No-attack records as a percentage
SELECT
    COUNT(*)                                                AS no_attack_records,
    ROUND(COUNT(*) * 100.0 /
        (SELECT COUNT(*) FROM cyber_attack_transformed_data), 2)
                                                            AS no_attack_pct
FROM  cyber_attack_transformed_data
WHERE attack_type = 'None';
-- Result: 329 | 54.83%


-- 4.3  No-attack records with elevated threat signals (potential false negatives / near-misses)
SELECT
    record_id,
    source_ip,
    threat_intelligence_score,
    geo_ip_risk_score,
    failed_login_attempts,
    port_scan_events,
    malware_alert_count,
    off_hours_activity,
    new_device_login
FROM  cyber_attack_transformed_data
WHERE attack_type = 'None'
  AND (
        threat_intelligence_score > 0.6
     OR failed_login_attempts >= 3
     OR port_scan_events > 2
     OR malware_alert_count > 0
  )
ORDER BY threat_intelligence_score DESC;


-- 4.4  Average feature values: attack records vs no-attack records
SELECT
    CASE WHEN attack_type <> 'None' THEN 'Attack' ELSE 'No Attack' END AS record_class,
    COUNT(*)                                                            AS record_count,
    ROUND(AVG(CAST(failed_login_attempts AS FLOAT)), 3)                 AS avg_failed_logins,
    ROUND(AVG(threat_intelligence_score), 3)                            AS avg_threat_score,
    ROUND(AVG(geo_ip_risk_score), 3)                                    AS avg_geo_risk,
    ROUND(AVG(CAST(port_scan_events AS FLOAT)), 3)                      AS avg_port_scans,
    ROUND(AVG(CAST(malware_alert_count AS FLOAT)), 3)                   AS avg_malware,
    ROUND(AVG(endpoint_cpu_usage_pct), 1)                               AS avg_cpu_pct,
    ROUND(AVG(outbound_data_mb), 2)                                     AS avg_outbound_mb
FROM  cyber_attack_transformed_data
GROUP BY record_class
ORDER BY record_class;


-- =============================================================================
-- SECTION 5 — TYPES OF CYBER ATTACKS
-- =============================================================================

-- 5.1  Count and percentage by attack type (all records including No Attack)
SELECT
    attack_type_display,
    COUNT(*)                                                                AS record_count,
    ROUND(COUNT(*) * 100.0 /
        (SELECT COUNT(*) FROM cyber_attack_transformed_data), 2)            AS pct_of_total,
    ROUND(COUNT(*) * 100.0 /
        NULLIF((SELECT COUNT(*) FROM cyber_attack_transformed_data
                WHERE attack_type <> 'None'), 0), 2)                        AS pct_of_attacks
FROM  cyber_attack_transformed_data
GROUP BY attack_type_display
ORDER BY record_count DESC;
-- Result:
--   No attack             : 329  (54.83%)  —
--   Brute Force           :  54  ( 9.00%)  (19.93% of attacks)
--   Malware               :  45  ( 7.50%)  (16.61%)
--   Port Scanning         :  41  ( 6.83%)  (15.13%)
--   DNS Tunneling         :  40  ( 6.67%)  (14.76%)
--   Data Exfiltration     :  38  ( 6.33%)  (14.02%)
--   Privilege Escalation  :  30  ( 5.00%)  (11.07%)
--   DDoS Preparation      :  23  ( 3.83%)  ( 8.49%)


-- 5.2  Detailed attack type breakdown with 24h flag and threat scores
SELECT
    attack_type,
    COUNT(*)                                                                AS total_count,
    SUM(CASE WHEN attack_within_24h = 'True'  THEN 1 ELSE 0 END)           AS within_24h,
    SUM(CASE WHEN attack_within_24h = 'False' THEN 1 ELSE 0 END)           AS after_24h,
    ROUND(AVG(threat_intelligence_score), 3)                                AS avg_threat_score,
    ROUND(AVG(geo_ip_risk_score), 3)                                        AS avg_geo_risk,
    ROUND(AVG(CAST(failed_login_attempts AS FLOAT)), 2)                     AS avg_failed_logins,
    ROUND(AVG(CAST(port_scan_events AS FLOAT)), 2)                          AS avg_port_scans,
    ROUND(AVG(outbound_data_mb), 2)                                         AS avg_outbound_mb
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None'
GROUP BY attack_type
ORDER BY total_count DESC;
-- Expected counts: Brute Force=54, Malware=45, Port Scanning=41,
--                  DNS Tunneling=40, Data Exfiltration=38,
--                  Privilege Escalation=30, DDoS Preparation=23


-- 5.3  Rank attack types by frequency
SELECT
    RANK() OVER (ORDER BY COUNT(*) DESC) AS rank_no,
    attack_type,
    COUNT(*)                              AS count,
    ROUND(COUNT(*) * 100.0 /
        (SELECT COUNT(*) FROM cyber_attack_transformed_data
         WHERE attack_type <> 'None'), 2) AS pct_of_attacks
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None'
GROUP BY attack_type
ORDER BY count DESC;


-- 5.4  Highest-risk attack records per type
SELECT
    record_id,
    source_ip,
    attack_type,
    threat_intelligence_score,
    geo_ip_risk_score,
    failed_login_attempts,
    malware_alert_count,
    asset_vulnerability_score,
    days_since_last_patch
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None'
ORDER BY
    threat_intelligence_score DESC,
    geo_ip_risk_score         DESC
LIMIT 20;


-- 5.5  Attack type by protocol
SELECT
    attack_type,
    protocol,
    COUNT(*) AS count
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None'
GROUP BY attack_type, protocol
ORDER BY attack_type, count DESC;


-- =============================================================================
-- SECTION 6 — SUPPORTING / COMBINED ANALYSIS
-- =============================================================================

-- 6.1  High-risk composite records
--      (threat score > 0.7  OR  malware alerts > 0  OR  port scans > 5)
SELECT
    record_id,
    source_ip,
    attack_type,
    threat_intelligence_score,
    malware_alert_count,
    port_scan_events,
    failed_login_attempts,
    geo_ip_risk_score,
    asset_vulnerability_score
FROM  cyber_attack_transformed_data
WHERE (threat_intelligence_score > 0.7
   OR  malware_alert_count        > 0
   OR  port_scan_events           > 5)
ORDER BY threat_intelligence_score DESC;


-- 6.2  Protocol distribution across all records
SELECT
    protocol,
    COUNT(*)                                                                AS record_count,
    ROUND(COUNT(*) * 100.0 /
        (SELECT COUNT(*) FROM cyber_attack_transformed_data), 2)            AS pct_of_total,
    SUM(CASE WHEN attack_type <> 'None' THEN 1 ELSE 0 END)                 AS attack_count,
    ROUND(SUM(CASE WHEN attack_type <> 'None' THEN 1.0 ELSE 0 END)
          / COUNT(*) * 100, 2)                                              AS attack_rate_pct
FROM  cyber_attack_transformed_data
GROUP BY protocol
ORDER BY record_count DESC;


-- 6.3  Critical vulnerability + long unpatched systems with active attacks
SELECT
    record_id,
    source_ip,
    asset_vulnerability_score,
    days_since_last_patch,
    attack_type,
    threat_intelligence_score
FROM  cyber_attack_transformed_data
WHERE asset_vulnerability_score > 7
  AND days_since_last_patch      > 60
  AND attack_type               <> 'None'
ORDER BY asset_vulnerability_score DESC, days_since_last_patch DESC;


-- 6.4  Off-hours + new device login correlation with attack type
SELECT
    attack_type,
    COUNT(*)                                                                AS total,
    SUM(CASE WHEN off_hours_activity = 'True' THEN 1 ELSE 0 END)           AS off_hours_count,
    SUM(CASE WHEN new_device_login   = 'True' THEN 1 ELSE 0 END)           AS new_device_count,
    SUM(CASE WHEN off_hours_activity = 'True'
              AND new_device_login   = 'True' THEN 1 ELSE 0 END)            AS both_flags_count
FROM  cyber_attack_transformed_data
WHERE attack_type <> 'None'
GROUP BY attack_type
ORDER BY both_flags_count DESC;


-- 6.5  Monthly/hourly attack distribution (requires event_date / event_hour columns)
SELECT
    year_month,
    COUNT(CASE WHEN attack_type <> 'None' THEN 1 END)   AS attacks,
    COUNT(CASE WHEN attack_type  = 'None' THEN 1 END)   AS no_attacks,
    COUNT(*)                                            AS total_records
FROM  cyber_attack_transformed_data
GROUP BY year_month
ORDER BY year_month;


-- 6.6  Outbound data anomalies linked to Data Exfiltration or DDoS Preparation
SELECT
    record_id,
    source_ip,
    attack_type,
    outbound_data_mb,
    bytes_per_sec,
    connection_duration_sec,
    firewall_deny_events
FROM  cyber_attack_transformed_data
WHERE outbound_data_mb > 50
   OR bytes_per_sec    > 50000
ORDER BY outbound_data_mb DESC;


-- 6.7  Summary dashboard KPIs in one statement
SELECT
    (SELECT COUNT(*)                        FROM cyber_attack_transformed_data)                 AS total_records,
    (SELECT COUNT(*)                        FROM cyber_attack_transformed_data
     WHERE  attack_type <> 'None')                                                              AS total_attacks,
    (SELECT COUNT(*)                        FROM cyber_attack_transformed_data
     WHERE  attack_within_24h = 'True')                                                         AS attacks_within_24h,
    (SELECT COUNT(*)                        FROM cyber_attack_transformed_data
     WHERE  attack_type = 'None')                                                               AS no_attack_records,
    (SELECT SUM(failed_login_attempts)      FROM cyber_attack_transformed_data)                 AS total_failed_logins,
    (SELECT COUNT(DISTINCT attack_type)     FROM cyber_attack_transformed_data
     WHERE  attack_type <> 'None')                                                              AS distinct_attack_types,
    (SELECT ROUND(COUNT(*) * 100.0 /
       (SELECT COUNT(*) FROM cyber_attack_transformed_data), 2)
       FROM  cyber_attack_transformed_data WHERE attack_type <> 'None')                         AS attack_rate_pct;
-- Expected: 600 | 271 | 271 | 329 | 808 | 7 | 45.17
