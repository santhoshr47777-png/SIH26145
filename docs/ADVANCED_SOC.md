# UniShield Advanced SOC Layer

The advanced layer is designed to sit on top of the existing passive PCAP/flow/detector/ML pipeline without changing the existing detector contracts.

## Implemented

- Alert normalization across DDoS, reconnaissance, C2/beaconing, DNS/DGA, encrypted traffic, and exfiltration outputs.
- Multi-signal incident correlation by source/destination.
- Risk aggregation with correlation bonuses and severity escalation.
- MITRE ATT&CK technique mapping for the major detector families.
- Network asset inventory with private/public/multicast/reserved classification.
- Network topology JSON containing nodes and directed flow edges.
- Transparent ML explanations based on observable network indicators. This is deliberately not presented as SHAP or another model-specific explanation method.
- SQLite persistence for incidents, normalized alerts, assets, and predictions.
- CSV/JSON outputs for downstream GUI widgets and integrations.
- Standalone HTML security report generation.
- Privacy posture remains read-only: no payload decryption and no active response are introduced by this layer.

## Output

After a normal analysis, `data/alerts/advanced/` contains:

- `summary.json`
- `incidents.json` / `incidents.csv`
- `alerts_normalized.csv`
- `assets.json` / `assets.csv`
- `topology.json`
- `ml_explanations.json`
- `unishield.db`
- `security_report.html`

## Architecture

`Scapy -> flow features -> rule detectors -> ML inference -> alert normalization -> correlation/risk scoring -> MITRE/assets/topology -> SQLite + JSON/CSV + HTML`

The next GUI phase can consume the JSON/SQLite outputs for incident cards, filtering, interactive timelines, topology visualization, and report actions without coupling the GUI to detector internals.
