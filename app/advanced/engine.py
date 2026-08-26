from __future__ import annotations

import csv
import html
import ipaddress
import json
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean


MITRE_MAP = {
    "DDOS": ("T1498", "Network Denial of Service"),
    "RECON": ("T1046", "Network Service Scanning"),
    "C2": ("T1071", "Application Layer Protocol"),
    "BEACON": ("T1071", "Application Layer Protocol"),
    "DNS": ("T1071.004", "DNS"),
    "DGA": ("T1568.002", "Dynamic Resolution: Domain Generation Algorithms"),
    "EXFIL": ("T1041", "Exfiltration Over C2 Channel"),
    "TLS": ("T1573", "Encrypted Channel"),
    "ENCRYPTED": ("T1573", "Encrypted Channel"),
}

SEVERITY_WEIGHT = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def _number(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _ip_scope(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
        if address.is_private:
            return "PRIVATE"
        if address.is_loopback:
            return "LOOPBACK"
        if address.is_multicast:
            return "MULTICAST"
        if address.is_reserved:
            return "RESERVED"
        return "PUBLIC"
    except ValueError:
        return "UNKNOWN"


def _normalise_alerts(alert_dir: Path) -> list[dict]:
    mapping = {
        "ddos.csv": "DDOS",
        "recon.csv": "RECON",
        "beacon.csv": "C2",
        "dns.csv": "DNS",
        "encrypted.csv": "TLS",
        "exfiltration.csv": "EXFIL",
    }
    alerts = []
    for filename, threat in mapping.items():
        for row in _read_csv(alert_dir / filename):
            score = _number(row.get("risk_score", row.get("score", 0)))
            severity = str(row.get("severity", "LOW")).upper()
            source = row.get("source_ip", row.get("source", "UNKNOWN"))
            destination = row.get("destination_ip", row.get("destination", "UNKNOWN"))
            evidence = row.get("evidence", "")
            try:
                flow_id = int(float(row.get("flow_id", 0)))
            except ValueError:
                flow_id = 0
            technique = MITRE_MAP.get(threat, ("", ""))
            alerts.append({
                "timestamp": row.get("timestamp", row.get("start_time", "")),
                "threat": threat,
                "flow_id": flow_id,
                "source": source,
                "destination": destination,
                "score": score,
                "severity": severity,
                "evidence": evidence,
                "mitre_id": technique[0],
                "mitre_name": technique[1],
            })
    return alerts


def _correlate(alerts: list[dict], window_seconds: int = 300) -> list[dict]:
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for alert in alerts:
        groups[(alert["source"], alert["destination"])].append(alert)

    incidents = []
    incident_id = 1
    for (source, destination), rows in groups.items():
        threats = sorted({row["threat"] for row in rows})
        scores = [row["score"] for row in rows]
        severity = max((row["severity"] for row in rows), key=lambda s: SEVERITY_WEIGHT.get(s, 0), default="LOW")
        unique_flows = sorted({row["flow_id"] for row in rows if row["flow_id"]})
        evidence = []
        techniques = []
        for row in rows:
            if row["evidence"] and row["evidence"] not in evidence:
                evidence.append(row["evidence"])
            if row["mitre_id"] and row["mitre_id"] not in {item["id"] for item in techniques}:
                techniques.append({"id": row["mitre_id"], "name": row["mitre_name"]})
        correlation_bonus = min(25, max(0, (len(threats) - 1) * 8))
        final_score = min(100, round(max(scores or [0]) + correlation_bonus + min(15, len(unique_flows) * 2), 1))
        if final_score >= 80:
            final_severity = "CRITICAL"
        elif final_score >= 55:
            final_severity = "HIGH"
        elif final_score >= 30:
            final_severity = "MEDIUM"
        else:
            final_severity = severity
        incidents.append({
            "incident_id": f"US-{incident_id:05d}",
            "source": source,
            "destination": destination,
            "threats": threats,
            "flows": unique_flows,
            "alert_count": len(rows),
            "risk_score": final_score,
            "severity": final_severity,
            "evidence": evidence,
            "mitre": techniques,
        })
        incident_id += 1
    incidents.sort(key=lambda item: (SEVERITY_WEIGHT.get(item["severity"], 0), item["risk_score"]), reverse=True)
    return incidents


def _asset_inventory(features: list[dict]) -> list[dict]:
    assets: dict[str, dict] = {}
    for row in features:
        source = row.get("source_ip", "")
        destination = row.get("destination_ip", "")
        for ip, role in ((source, "SOURCE"), (destination, "DESTINATION")):
            if not ip:
                continue
            item = assets.setdefault(ip, {
                "ip": ip,
                "scope": _ip_scope(ip),
                "roles": set(),
                "flows": 0,
                "bytes": 0,
                "destinations": set(),
                "ports": set(),
            })
            item["roles"].add(role)
            item["flows"] += 1
            item["bytes"] += int(_number(row.get("total_bytes")))
            if destination and ip == source:
                item["destinations"].add(destination)
            port = row.get("destination_port")
            if port:
                item["ports"].add(str(port))
    output = []
    for item in assets.values():
        output.append({
            "ip": item["ip"],
            "scope": item["scope"],
            "roles": sorted(item["roles"]),
            "flows": item["flows"],
            "bytes": item["bytes"],
            "unique_destinations": len(item["destinations"]),
            "ports": sorted(item["ports"], key=lambda x: int(x) if x.isdigit() else x),
        })
    return sorted(output, key=lambda x: x["flows"], reverse=True)


def _topology(features: list[dict]) -> dict:
    nodes = {}
    edges = Counter()
    for row in features:
        src = row.get("source_ip", "")
        dst = row.get("destination_ip", "")
        if not src or not dst:
            continue
        nodes[src] = {"ip": src, "scope": _ip_scope(src)}
        nodes[dst] = {"ip": dst, "scope": _ip_scope(dst)}
        edges[(src, dst)] += 1
    return {
        "nodes": list(nodes.values()),
        "edges": [{"source": s, "destination": d, "flows": n} for (s, d), n in edges.items()],
    }


def _explain_ml(predictions: list[dict], features_by_id: dict[int, dict]) -> list[dict]:
    explanations = []
    for row in predictions:
        try:
            flow_id = int(float(row.get("flow_id", 0)))
        except ValueError:
            flow_id = 0
        feature = features_by_id.get(flow_id, {})
        indicators = []
        if _number(feature.get("packets_per_second")) > 1000:
            indicators.append("elevated packet rate")
        if _number(feature.get("bytes_per_second")) > 1_000_000:
            indicators.append("elevated byte rate")
        if _number(feature.get("syn_ratio")) >= 0.8:
            indicators.append("high SYN concentration")
        if _number(feature.get("unique_destination_ports")) >= 10:
            indicators.append("many destination ports")
        if _number(feature.get("unique_destination_hosts")) >= 10:
            indicators.append("many destination hosts")
        if _number(feature.get("interarrival_std")) > 0 and _number(feature.get("interarrival_mean")) > 0:
            ratio = _number(feature.get("interarrival_std")) / _number(feature.get("interarrival_mean"))
            if ratio < 0.25:
                indicators.append("regular packet timing")
        explanations.append({
            "flow_id": flow_id,
            "prediction": row.get("prediction", row.get("ml_prediction", "UNKNOWN")),
            "confidence": _number(row.get("confidence", row.get("ml_confidence", 0))),
            "method": "transparent network-indicator explanation",
            "indicators": indicators,
        })
    return explanations


def _write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, default=str), encoding="utf-8")


def _write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    keys = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: json.dumps(row[key]) if isinstance(row[key], (list, dict)) else row.get(key, "") for key in keys})


def _store_sqlite(db_path: Path, incidents: list[dict], alerts: list[dict], assets: list[dict], predictions: list[dict]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY, source TEXT, destination TEXT,
            risk_score REAL, severity TEXT, alert_count INTEGER,
            threats TEXT, evidence TEXT, mitre TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, threat TEXT,
            flow_id INTEGER, source TEXT, destination TEXT, score REAL,
            severity TEXT, evidence TEXT, mitre_id TEXT, mitre_name TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS assets (
            ip TEXT PRIMARY KEY, scope TEXT, roles TEXT, flows INTEGER,
            bytes INTEGER, unique_destinations INTEGER, ports TEXT
        );
        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, flow_id INTEGER,
            prediction TEXT, confidence REAL, raw_json TEXT
        );
        """)
        now = datetime.now(timezone.utc).isoformat()
        for item in incidents:
            db.execute("INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)", (
                item["incident_id"], item["source"], item["destination"], item["risk_score"],
                item["severity"], item["alert_count"], json.dumps(item["threats"]),
                json.dumps(item["evidence"]), json.dumps(item["mitre"]), now,
            ))
        for row in alerts:
            db.execute("INSERT INTO alerts (timestamp,threat,flow_id,source,destination,score,severity,evidence,mitre_id,mitre_name,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", (
                row["timestamp"], row["threat"], row["flow_id"], row["source"], row["destination"],
                row["score"], row["severity"], row["evidence"], row["mitre_id"], row["mitre_name"], now,
            ))
        for row in assets:
            db.execute("INSERT OR REPLACE INTO assets VALUES (?,?,?,?,?,?,?)", (
                row["ip"], row["scope"], json.dumps(row["roles"]), row["flows"], row["bytes"],
                row["unique_destinations"], json.dumps(row["ports"]),
            ))
        for row in predictions:
            db.execute("INSERT INTO predictions (flow_id,prediction,confidence,raw_json) VALUES (?,?,?,?)", (
                int(_number(row.get("flow_id"))), row.get("prediction", row.get("ml_prediction", "UNKNOWN")),
                _number(row.get("confidence", row.get("ml_confidence", 0))), json.dumps(row),
            ))
        db.commit()


def _write_report(path: Path, incidents: list[dict], assets: list[dict], alerts: list[dict], predictions: list[dict]) -> None:
    high = sum(1 for item in incidents if item["severity"] in {"HIGH", "CRITICAL"})
    rows = "".join(
        f"<tr><td>{html.escape(i['incident_id'])}</td><td>{html.escape(i['source'])}</td><td>{html.escape(i['destination'])}</td><td>{i['risk_score']}</td><td>{html.escape(i['severity'])}</td><td>{html.escape(', '.join(i['threats']))}</td></tr>"
        for i in incidents[:50]
    )
    asset_rows = "".join(
        f"<tr><td>{html.escape(a['ip'])}</td><td>{a['scope']}</td><td>{a['flows']}</td><td>{a['bytes']}</td><td>{a['unique_destinations']}</td></tr>"
        for a in assets[:50]
    )
    document = f"""<!doctype html><html><head><meta charset='utf-8'><title>UniShield Security Report</title>
<style>body{{font-family:Segoe UI,Arial;background:#080d18;color:#e6edf7;padding:32px}}table{{border-collapse:collapse;width:100%;margin:16px 0}}th,td{{border:1px solid #263650;padding:8px;text-align:left}}th{{background:#111a2b}}.metric{{display:inline-block;background:#111a2b;padding:16px;margin:4px;border-radius:8px}}h1{{color:#fff}}</style></head>
<body><h1>UniShield Security Assessment</h1><p>Read-only network telemetry and automated detector/ML analysis.</p>
<div class='metric'>Alerts: {len(alerts)}</div><div class='metric'>Incidents: {len(incidents)}</div><div class='metric'>High/Critical: {high}</div><div class='metric'>ML Predictions: {len(predictions)}</div>
<h2>Correlated Incidents</h2><table><tr><th>ID</th><th>Source</th><th>Destination</th><th>Risk</th><th>Severity</th><th>Threats</th></tr>{rows}</table>
<h2>Network Assets</h2><table><tr><th>IP</th><th>Scope</th><th>Flows</th><th>Bytes</th><th>Destinations</th></tr>{asset_rows}</table>
</body></html>"""
    path.write_text(document, encoding="utf-8")


def run_advanced_analysis(alert_dir: str | Path, output_dir: str | Path | None = None) -> dict:
    alert_path = Path(alert_dir)
    output = Path(output_dir) if output_dir else alert_path / "advanced"
    output.mkdir(parents=True, exist_ok=True)

    alerts = _normalise_alerts(alert_path)
    features = _read_csv(alert_path / "features.csv")
    predictions = _read_csv(alert_path / "ml_predictions.csv")
    features_by_id = {}
    for row in features:
        try:
            features_by_id[int(float(row.get("flow_id", 0)))] = row
        except ValueError:
            continue

    incidents = _correlate(alerts)
    assets = _asset_inventory(features)
    topology = _topology(features)
    explanations = _explain_ml(predictions, features_by_id)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "alerts": len(alerts),
        "incidents": len(incidents),
        "high_or_critical": sum(1 for i in incidents if i["severity"] in {"HIGH", "CRITICAL"}),
        "critical": sum(1 for i in incidents if i["severity"] == "CRITICAL"),
        "assets": len(assets),
        "flows": len(features),
        "predictions": len(predictions),
        "architecture": ["Scapy", "flow aggregation", "rule-based detectors", "ML inference", "correlation", "SQLite", "HTML reporting"],
        "privacy": ["read-only ingest", "no payload decryption", "no active response"],
    }

    _write_json(output / "summary.json", summary)
    _write_json(output / "incidents.json", incidents)
    _write_json(output / "assets.json", assets)
    _write_json(output / "topology.json", topology)
    _write_json(output / "ml_explanations.json", explanations)
    _write_csv(output / "incidents.csv", incidents)
    _write_csv(output / "assets.csv", assets)
    _write_csv(output / "alerts_normalized.csv", alerts)
    _store_sqlite(output / "unishield.db", incidents, alerts, assets, predictions)
    _write_report(output / "security_report.html", incidents, assets, alerts, predictions)

    return {
        "summary": summary,
        "incidents": incidents,
        "assets": assets,
        "topology": topology,
        "ml_explanations": explanations,
        "output_dir": str(output),
    }
