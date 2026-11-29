"""
cyber_attack_analysis.py
========================
Standalone Python analysis script for the Cybersecurity Attack Prediction dataset.
Dataset  : cyber_attack_transformed_data.xlsx  (600 records, 37 columns)
Period   : January 2026
Analysis : openpyxl-based — no pandas required (pure stdlib + openpyxl).

Covers
------
1. Total attacks
2. Attacks within 24 hours
3. Failed login attempts
4. No-attack records
5. Types of cyber attacks (distribution, within-24h breakdown)
"""

import sys
import json
from pathlib import Path

# ---------------------------------------------------------------------------
# 0.  Locate the dataset
# ---------------------------------------------------------------------------
SCRIPT_DIR = Path(__file__).parent
DATASET_PATH = SCRIPT_DIR.parent / "cyber_attack_transformed_data.xlsx"

if not DATASET_PATH.exists():
    print(f"[ERROR] Dataset not found at: {DATASET_PATH}", file=sys.stderr)
    print("        Place cyber_attack_transformed_data.xlsx in the project root.", file=sys.stderr)
    sys.exit(1)

try:
    import openpyxl
except ImportError:
    print("[ERROR] openpyxl is not installed. Run: pip install openpyxl", file=sys.stderr)
    sys.exit(1)

print(f"Loading dataset: {DATASET_PATH.name}")
wb = openpyxl.load_workbook(DATASET_PATH, read_only=True, data_only=True)
ws = wb.active

# ---------------------------------------------------------------------------
# 1.  Read rows into dicts using the header row
# ---------------------------------------------------------------------------
rows = list(ws.iter_rows(values_only=True))
if not rows:
    print("[ERROR] Worksheet is empty.", file=sys.stderr)
    sys.exit(1)

headers = [str(h).strip() if h is not None else f"col_{i}" for i, h in enumerate(rows[0])]
records = []
for row in rows[1:]:
    rec = {headers[i]: (row[i] if i < len(row) else None) for i in range(len(headers))}
    records.append(rec)

wb.close()
total_records = len(records)
print(f"Rows loaded: {total_records}  |  Columns: {len(headers)}\n")

# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------
def _bool(val) -> bool:
    """Normalise True / 'True' / 1 / '1' to Python bool."""
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    return str(val).strip().lower() in ("true", "1", "yes")


def _int(val, default: int = 0) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _float(val, default: float = 0.0) -> float:
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _str(val, default: str = "") -> str:
    if val is None:
        return default
    return str(val).strip()


# ---------------------------------------------------------------------------
# 2.  TOTAL ATTACKS
# ---------------------------------------------------------------------------
total_attacks = sum(
    1 for r in records
    if _str(r.get("attack_type")) not in ("None", "", "none")
)

# ---------------------------------------------------------------------------
# 3.  ATTACKS WITHIN 24 HOURS
# ---------------------------------------------------------------------------
attacks_within_24h = sum(
    1 for r in records
    if _str(r.get("attack_type")) not in ("None", "", "none")
    and _bool(r.get("attack_within_24h"))
)
attacks_after_24h = total_attacks - attacks_within_24h

# ---------------------------------------------------------------------------
# 4.  FAILED LOGIN ATTEMPTS
# ---------------------------------------------------------------------------
total_failed_logins        = sum(_int(r.get("failed_login_attempts")) for r in records)
records_with_failed_logins = sum(1 for r in records if _int(r.get("failed_login_attempts")) > 0)
records_repeated_failed    = sum(1 for r in records if _int(r.get("failed_login_attempts")) > 1)
records_high_failed        = sum(1 for r in records if _int(r.get("failed_login_attempts")) >= 5)
records_high_auth_fail     = sum(1 for r in records if _float(r.get("authentication_failure_rate")) > 0.5)
records_high_login_dev     = sum(1 for r in records if _float(r.get("login_behavior_deviation")) > 2.0)

# Failed-login distribution: bucket by count (0, 1, 2, …)
failed_login_distribution: dict[int, int] = {}
for r in records:
    bucket = _int(r.get("failed_login_attempts"))
    failed_login_distribution[bucket] = failed_login_distribution.get(bucket, 0) + 1
failed_login_distribution = dict(sorted(failed_login_distribution.items()))

# ---------------------------------------------------------------------------
# 5.  NO-ATTACK RECORDS
# ---------------------------------------------------------------------------
no_attack_records = sum(
    1 for r in records
    if _str(r.get("attack_type")) in ("None", "", "none")
)

# ---------------------------------------------------------------------------
# 6.  TYPES OF CYBER ATTACKS
# ---------------------------------------------------------------------------
attack_type_counts:    dict[str, int] = {}
attack_type_within24h: dict[str, int] = {}
attack_type_after24h:  dict[str, int] = {}

for r in records:
    atype = _str(r.get("attack_type"))
    if atype in ("None", "", "none"):
        continue
    attack_type_counts[atype] = attack_type_counts.get(atype, 0) + 1
    if _bool(r.get("attack_within_24h")):
        attack_type_within24h[atype] = attack_type_within24h.get(atype, 0) + 1
    else:
        attack_type_after24h[atype] = attack_type_after24h.get(atype, 0) + 1

# Sort descending by count
attack_type_counts    = dict(sorted(attack_type_counts.items(),    key=lambda x: -x[1]))
attack_type_within24h = dict(sorted(attack_type_within24h.items(), key=lambda x: -x[1]))

# ---------------------------------------------------------------------------
# 7.  ADDITIONAL THREAT INDICATORS (supporting analysis)
# ---------------------------------------------------------------------------
# Threat intelligence
high_threat_count = sum(1 for r in records if _float(r.get("threat_intelligence_score")) > 0.7)
# Geo IP risk
high_geo_risk     = sum(1 for r in records if _float(r.get("geo_ip_risk_score")) > 0.7)
# Port scan events
total_port_scans  = sum(_int(r.get("port_scan_events")) for r in records)
# Malware alerts
total_malware     = sum(_int(r.get("malware_alert_count")) for r in records)
# DNS anomalies
total_dns         = sum(_int(r.get("dns_anomaly_count")) for r in records)
# Suspicious processes
rec_susp_proc     = sum(1 for r in records if _int(r.get("suspicious_process_events")) > 0)
# Firewall deny
total_fw_deny     = sum(_int(r.get("firewall_deny_events")) for r in records)
# Off-hours activity
off_hours_count   = sum(1 for r in records if _bool(r.get("off_hours_activity")))
# New device login
new_device_count  = sum(1 for r in records if _bool(r.get("new_device_login")))
# High CPU (> 80 %)
high_cpu          = sum(1 for r in records if _float(r.get("endpoint_cpu_usage_pct")) > 80)
# Critical vulnerability (score > 7)
critical_vuln     = sum(1 for r in records if _float(r.get("asset_vulnerability_score")) > 7)
# Long unpatched (> 90 days)
long_unpatched    = sum(1 for r in records if _int(r.get("days_since_last_patch")) > 90)
# High outbound data (> 50 MB)
high_outbound     = sum(1 for r in records if _float(r.get("outbound_data_mb")) > 50)

# Protocol distribution
protocol_counts: dict[str, int] = {}
for r in records:
    p = _str(r.get("protocol"), "Unknown")
    protocol_counts[p] = protocol_counts.get(p, 0) + 1
protocol_counts = dict(sorted(protocol_counts.items(), key=lambda x: -x[1]))

# ---------------------------------------------------------------------------
# 8.  DERIVED RATES
# ---------------------------------------------------------------------------
attack_rate            = round(total_attacks      / total_records * 100, 2) if total_records else 0.0
no_attack_rate         = round(no_attack_records  / total_records * 100, 2) if total_records else 0.0
within_24h_rate_total  = round(attacks_within_24h / total_records * 100, 2) if total_records else 0.0
within_24h_rate_attack = round(attacks_within_24h / total_attacks * 100, 2) if total_attacks else 0.0

# ---------------------------------------------------------------------------
# 9.  PRINT REPORT
# ---------------------------------------------------------------------------
SEP = "=" * 60

def _pct_bar(pct: float, width: int = 30) -> str:
    filled = int(round(pct / 100 * width))
    return "#" * filled + "." * (width - filled)


print(SEP)
print("  CYBERSECURITY ATTACK PREDICTION - ANALYSIS REPORT")
print(f"  Dataset : cyber_attack_transformed_data.xlsx")
print(f"  Records : {total_records}  |  Columns: {len(headers)}")
print(SEP)

# --- Section 1: Total Attacks ---
print("\n--- 1. TOTAL ATTACKS " + "-"*39)
print(f"  Total Records          : {total_records}")
print(f"  Total Cyber Attacks    : {total_attacks}  ({attack_rate}%)")
print(f"  No-Attack Records      : {no_attack_records}  ({no_attack_rate}%)")
print(f"  Overall Attack Rate    : {_pct_bar(attack_rate)}  {attack_rate}%")

# --- Section 2: Attacks Within 24 Hours ---
print("\n--- 2. ATTACKS WITHIN 24 HOURS " + "-"*29)
print(f"  Attacks Within 24h     : {attacks_within_24h}  ({within_24h_rate_attack}% of attacks)")
print(f"  Attacks After 24h      : {attacks_after_24h}")
print(f"  Within-24h (% of total): {within_24h_rate_total}%")
print(f"  Within-24h bar         : {_pct_bar(within_24h_rate_attack)}  {within_24h_rate_attack}%")

# --- Section 3: Failed Login Attempts ---
print("\n--- 3. FAILED LOGIN ATTEMPTS " + "-"*31)
print(f"  Total Failed Logins (sum)        : {total_failed_logins}")
print(f"  Records With Any Failed Logins   : {records_with_failed_logins}")
print(f"  Records With Repeated (> 1)      : {records_repeated_failed}")
print(f"  Records With High Failed (>= 5)  : {records_high_failed}")
print(f"  High Auth Failure Rate (> 50%)   : {records_high_auth_fail}")
print(f"  High Login Deviation (> 2.0)     : {records_high_login_dev}")
print(f"\n  Failed Login Distribution (count -> frequency):")
for bucket, freq in failed_login_distribution.items():
    pct = freq / total_records * 100
    print(f"    {bucket} failed logins : {freq:>4} records  ({pct:.1f}%)  {_pct_bar(pct, 20)}")

# --- Section 4: No-Attack Records ---
print("\n--- 4. NO-ATTACK RECORDS " + "-"*35)
print(f"  No-Attack Records      : {no_attack_records}  ({no_attack_rate}%)")
print(f"  Attack Records         : {total_attacks}  ({attack_rate}%)")
print(f"  No-Attack bar          : {_pct_bar(no_attack_rate)}  {no_attack_rate}%")

# --- Section 5: Types of Cyber Attacks ---
print("\n--- 5. TYPES OF CYBER ATTACKS " + "-"*30)
print(f"  {'Attack Type':<25} {'Count':>6}  {'% of Total':>10}  {'% of Attacks':>12}  {'Within 24h':>10}  {'After 24h':>9}")
print(f"  {'-'*25} {'-'*6}  {'-'*10}  {'-'*12}  {'-'*10}  {'-'*9}")
for atype, cnt in attack_type_counts.items():
    pct_total   = round(cnt / total_records * 100, 2)
    pct_attacks = round(cnt / total_attacks * 100,  2) if total_attacks else 0
    w24  = attack_type_within24h.get(atype, 0)
    a24  = attack_type_after24h.get(atype, 0)
    print(f"  {atype:<25} {cnt:>6}  {pct_total:>9.2f}%  {pct_attacks:>11.2f}%  {w24:>10}  {a24:>9}")

print(f"\n  {'No Attack':<25} {no_attack_records:>6}  {no_attack_rate:>9.2f}%  {'---':>12}")

# --- Section 6: Supporting Indicators ---
print("\n--- 6. SUPPORTING THREAT INDICATORS " + "-"*24)
print(f"  High Threat Intel Score (> 0.7)  : {high_threat_count}")
print(f"  High Geo-IP Risk Score  (> 0.7)  : {high_geo_risk}")
print(f"  Total Port Scan Events            : {total_port_scans}")
print(f"  Total Malware Alerts              : {total_malware}")
print(f"  Total DNS Anomalies               : {total_dns}")
print(f"  Records w/ Suspicious Processes   : {rec_susp_proc}")
print(f"  Total Firewall Deny Events        : {total_fw_deny}")
print(f"  Off-Hours Activity Records        : {off_hours_count}")
print(f"  New Device Login Records          : {new_device_count}")
print(f"  High CPU Usage (> 80%)            : {high_cpu}")
print(f"  Critical Vulnerability (score>7)  : {critical_vuln}")
print(f"  Long Unpatched Systems (>90 days) : {long_unpatched}")
print(f"  High Outbound Data (> 50 MB)      : {high_outbound}")
print(f"\n  Protocol Distribution:")
for proto, cnt in protocol_counts.items():
    pct = cnt / total_records * 100
    print(f"    {proto:<8} : {cnt:>4} records  ({pct:.1f}%)")

# ---------------------------------------------------------------------------
# 10.  JSON SUMMARY (machine-readable)
# ---------------------------------------------------------------------------
summary = {
    "dataset": "cyber_attack_transformed_data.xlsx",
    "totalRecords": total_records,
    "totalColumns": len(headers),

    "section1_totalAttacks": {
        "totalAttacks": total_attacks,
        "attackRate_pct": attack_rate,
        "noAttackRecords": no_attack_records,
        "noAttackRate_pct": no_attack_rate,
    },
    "section2_attacksWithin24h": {
        "attacksWithin24h": attacks_within_24h,
        "attacksAfter24h": attacks_after_24h,
        "within24hRate_ofTotal_pct": within_24h_rate_total,
        "within24hRate_ofAttacks_pct": within_24h_rate_attack,
    },
    "section3_failedLoginAttempts": {
        "totalFailedLogins": total_failed_logins,
        "recordsWithAnyFailed": records_with_failed_logins,
        "recordsRepeatedFailed_gt1": records_repeated_failed,
        "recordsHighFailed_gte5": records_high_failed,
        "highAuthFailureRate_gt50pct": records_high_auth_fail,
        "highLoginDeviation_gt2": records_high_login_dev,
        "distribution": failed_login_distribution,
    },
    "section4_noAttackRecords": {
        "noAttackRecords": no_attack_records,
        "noAttackRate_pct": no_attack_rate,
    },
    "section5_attackTypes": {
        "typeBreakdown": {
            atype: {
                "count": cnt,
                "pct_of_total": round(cnt / total_records * 100, 2),
                "pct_of_attacks": round(cnt / total_attacks * 100, 2) if total_attacks else 0,
                "within24h": attack_type_within24h.get(atype, 0),
                "after24h": attack_type_after24h.get(atype, 0),
            }
            for atype, cnt in attack_type_counts.items()
        }
    },
    "section6_threatIndicators": {
        "highThreatIntelScore_gt07": high_threat_count,
        "highGeoIpRisk_gt07": high_geo_risk,
        "totalPortScanEvents": total_port_scans,
        "totalMalwareAlerts": total_malware,
        "totalDnsAnomalies": total_dns,
        "recordsWithSuspiciousProcess": rec_susp_proc,
        "totalFirewallDenyEvents": total_fw_deny,
        "offHoursActivityRecords": off_hours_count,
        "newDeviceLoginRecords": new_device_count,
        "highCpuUsage_gt80pct": high_cpu,
        "criticalVulnerability_gt7": critical_vuln,
        "longUnpatched_gt90days": long_unpatched,
        "highOutboundData_gt50mb": high_outbound,
        "protocolDistribution": protocol_counts,
    },
}

json_output_path = SCRIPT_DIR / "analysis_results.json"
with open(json_output_path, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)

print(f"\n{SEP}")
print(f"  JSON summary saved -> {json_output_path.name}")
print(SEP)
