from __future__ import annotations

import json
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication, QFrame, QGridLayout, QHBoxLayout, QHeaderView,
    QLabel, QMainWindow, QPushButton, QStackedWidget, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget, QMessageBox
)

from app.advanced import run_advanced_analysis
from app.gui.main_window import UniShieldWindow

BASE_DIR = Path(__file__).resolve().parents[2]
ALERT_DIR = BASE_DIR / "data" / "alerts"
ADV_DIR = ALERT_DIR / "advanced"

STYLE = """
QMainWindow, QWidget { background:#080d18; color:#e6edf7; font-family:'Segoe UI'; }
QFrame#Sidebar, QFrame#TopBar { background:#0d1422; border-color:#202c40; }
QFrame#Card { background:#111a2b; border:1px solid #22314a; border-radius:12px; }
QLabel#Logo { font-size:24px; font-weight:800; }
QLabel#PageTitle { font-size:26px; font-weight:800; }
QLabel#Subtitle { color:#8190a8; font-size:12px; }
QLabel#MetricTitle { color:#8190a8; font-size:11px; font-weight:600; }
QLabel#MetricValue { font-size:28px; font-weight:800; }
QLabel#SectionTitle { font-size:16px; font-weight:700; }
QPushButton#Nav { background:transparent; border:none; border-radius:7px; padding:11px 14px; text-align:left; color:#aab7ca; }
QPushButton#Nav:hover { background:#162238; color:white; }
QPushButton#NavActive { background:#1d4ed8; border:none; border-radius:7px; padding:11px 14px; text-align:left; color:white; font-weight:700; }
QPushButton#Primary { background:#2563eb; border:none; border-radius:7px; padding:10px 16px; color:white; font-weight:700; }
QPushButton#Secondary { background:#162238; border:1px solid #2b3c58; border-radius:7px; padding:10px 16px; color:#dce6f4; }
QTableWidget { background:#0d1422; border:1px solid #22314a; gridline-color:#1e2b40; }
QHeaderView::section { background:#111a2b; color:#8291a8; border:none; padding:9px; font-weight:600; }
"""


class Metric(QFrame):
    def __init__(self, title: str):
        super().__init__()
        self.setObjectName('Card')
        box = QVBoxLayout(self)
        a = QLabel(title); a.setObjectName('MetricTitle')
        self.value = QLabel('0'); self.value.setObjectName('MetricValue')
        box.addWidget(a); box.addWidget(self.value)


class AdvancedSOCWindow(QMainWindow):
    """Production-oriented SOC shell over UniShield's existing sensor/detector stack.

    The GUI intentionally exposes operational outcomes instead of separate PCAP,
    ML, flow-explorer and report pages. Those remain backend capabilities.
    """

    def __init__(self):
        super().__init__()
        self.setWindowTitle('UniShield — Advanced Security Operations Center')
        self.resize(1500, 900)
        self.setMinimumSize(1200, 750)
        self.setStyleSheet(STYLE)
        self._build()
        self.refresh()
        timer = QTimer(self); timer.timeout.connect(self.refresh); timer.start(5000)

    def _build(self):
        root = QWidget(); self.setCentralWidget(root)
        root_layout = QHBoxLayout(root); root_layout.setContentsMargins(0,0,0,0); root_layout.setSpacing(0)
        root_layout.addWidget(self._sidebar())
        center = QWidget(); c = QVBoxLayout(center); c.setContentsMargins(0,0,0,0); c.setSpacing(0)
        c.addWidget(self._topbar())
        self.stack = QStackedWidget()
        self.dashboard = self._dashboard()
        self.threats = self._threats()
        self.assets = self._assets()
        self.topology = self._topology()
        self.incidents = self._incidents()
        self.live = self._live()
        for page in (self.dashboard,self.live,self.threats,self.assets,self.topology,self.incidents): self.stack.addWidget(page)
        c.addWidget(self.stack); root_layout.addWidget(center)

    def _sidebar(self):
        side = QFrame(); side.setObjectName('Sidebar'); side.setFixedWidth(235)
        l=QVBoxLayout(side); l.setContentsMargins(16,18,16,18)
        logo=QLabel('🛡 UniShield'); logo.setObjectName('Logo'); l.addWidget(logo)
        s=QLabel('Advanced Passive SOC'); s.setObjectName('Subtitle'); l.addWidget(s); l.addSpacing(28)
        self.nav=[]
        items=[('◈  Dashboard',0),('◉  Live Monitor',1),('⚠  Threat Center',2),('▦  Asset Inventory',3),('⌘  Network Topology',4),('◫  Incidents',5)]
        for text,i in items:
            b=QPushButton(text); b.setObjectName('NavActive' if i==0 else 'Nav'); b.clicked.connect(lambda _,x=i:self.change_page(x)); self.nav.append(b); l.addWidget(b)
        l.addStretch(); online=QLabel('● SENSOR ONLINE'); online.setStyleSheet('color:#37d67a;font-weight:700'); l.addWidget(online)
        ro=QLabel('READ-ONLY TELEMETRY'); ro.setStyleSheet('color:#8190a8'); l.addWidget(ro)
        return side

    def _topbar(self):
        bar=QFrame(); bar.setObjectName('TopBar'); bar.setFixedHeight(62); l=QHBoxLayout(bar); l.setContentsMargins(20,8,20,8)
        self.status=QLabel('SYSTEM READY'); self.status.setStyleSheet('color:#37d67a;font-weight:700'); l.addWidget(self.status); l.addStretch()
        l.addWidget(QLabel('PASSIVE SENSOR')); self.clock=QLabel(); l.addWidget(self.clock); self._tick(); return bar

    def _tick(self):
        from datetime import datetime
        self.clock.setText(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        QTimer.singleShot(1000,self._tick)

    def _header(self,title,subtitle):
        w=QWidget(); l=QVBoxLayout(w); a=QLabel(title); a.setObjectName('PageTitle'); b=QLabel(subtitle); b.setObjectName('Subtitle'); l.addWidget(a); l.addWidget(b); return w

    def _dashboard(self):
        p=QWidget(); l=QVBoxLayout(p); h=QHBoxLayout(); h.addWidget(self._header('Security Operations Center','Correlated network intelligence • passive • read-only')); h.addStretch(); r=QPushButton('↻ Refresh Intelligence'); r.setObjectName('Secondary'); r.clicked.connect(self.refresh); h.addWidget(r); l.addLayout(h)
        grid=QGridLayout(); self.m_alert=Metric('Normalized Alerts'); self.m_inc=Metric('Correlated Incidents'); self.m_high=Metric('High / Critical'); self.m_assets=Metric('Assets');
        for i,m in enumerate((self.m_alert,self.m_inc,self.m_high,self.m_assets)): grid.addWidget(m,0,i)
        l.addLayout(grid)
        card=QFrame(); card.setObjectName('Card'); x=QVBoxLayout(card); t=QLabel('Threat Intelligence'); t.setObjectName('SectionTitle'); x.addWidget(t); self.threat_summary=QTableWidget(); self._table(self.threat_summary,['Threat','Alerts','Highest Severity','MITRE']); x.addWidget(self.threat_summary); l.addWidget(card)
        card2=QFrame(); card2.setObjectName('Card'); x=QVBoxLayout(card2); t=QLabel('Priority Incidents'); t.setObjectName('SectionTitle'); x.addWidget(t); self.priority=QTableWidget(); self._table(self.priority,['Incident','Source','Destination','Risk','Severity','Techniques']); x.addWidget(self.priority); l.addWidget(card2); return p

    def _threats(self):
        p=QWidget(); l=QVBoxLayout(p); l.addWidget(self._header('Threat Center','Detector evidence, severity and MITRE ATT&CK mapping')); self.threat_table=QTableWidget(); self._table(self.threat_table,['Threat','Flow','Source','Destination','Score','Severity','MITRE','Evidence']); l.addWidget(self.threat_table); return p

    def _assets(self):
        p=QWidget(); l=QVBoxLayout(p); l.addWidget(self._header('Asset Inventory','Observed endpoints, scope, traffic volume and exposed ports')); self.asset_table=QTableWidget(); self._table(self.asset_table,['IP','Scope','Roles','Flows','Bytes','Destinations','Ports']); l.addWidget(self.asset_table); return p

    def _topology(self):
        p=QWidget(); l=QVBoxLayout(p); l.addWidget(self._header('Network Topology','Observed communication graph derived from flow telemetry')); self.edge_table=QTableWidget(); self._table(self.edge_table,['Source','Destination','Flows']); l.addWidget(self.edge_table); return p

    def _incidents(self):
        p=QWidget(); l=QVBoxLayout(p); l.addWidget(self._header('Incident Queue','Correlated detections prioritized by risk')); self.incident_table=QTableWidget(); self._table(self.incident_table,['ID','Source','Destination','Risk','Severity','Threats','MITRE']); l.addWidget(self.incident_table); return p

    def _live(self):
        p=QWidget(); l=QVBoxLayout(p); l.addWidget(self._header('Live Monitor','Passive Wi-Fi sensor with automated detector pipeline'))
        card=QFrame(); card.setObjectName('Card'); x=QVBoxLayout(card); x.addWidget(QLabel('The live sensor remains the collection layer. New captures are analyzed by the existing detector pipeline, then correlated by the advanced SOC layer.'))
        start=QPushButton('▶ START LIVE SENSOR'); start.setObjectName('Primary'); start.clicked.connect(self._start_live); stop=QPushButton('■ STOP SENSOR'); stop.setObjectName('Secondary'); stop.clicked.connect(self._stop_live); row=QHBoxLayout(); row.addWidget(start); row.addWidget(stop); row.addStretch(); x.addLayout(row); self.live_log=QLabel('Waiting for sensor telemetry…'); self.live_log.setObjectName('Subtitle'); x.addWidget(self.live_log); l.addWidget(card); l.addStretch(); return p

    def _start_live(self):
        if hasattr(super(), 'start_live_capture'):
            try: super().start_live_capture()
            except Exception as e: self.live_log.setText(f'Sensor start error: {e}')

    def _stop_live(self):
        try: super().stop_live_capture()
        except Exception as e: self.live_log.setText(f'Sensor stop error: {e}')

    def _table(self,t,headers):
        t.setColumnCount(len(headers)); t.setHorizontalHeaderLabels(headers); t.setSelectionBehavior(QTableWidget.SelectRows); t.verticalHeader().setVisible(False); t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)

    def change_page(self,i):
        self.stack.setCurrentIndex(i)
        for n,b in enumerate(self.nav): b.setObjectName('NavActive' if n==i else 'Nav'); b.style().unpolish(b); b.style().polish(b)
        self.refresh()

    def _read_json(self,name,default):
        p=ADV_DIR/name
        try: return json.loads(p.read_text(encoding='utf-8'))
        except (FileNotFoundError,json.JSONDecodeError): return default

    def refresh(self):
        try:
            result=run_advanced_analysis(ALERT_DIR, ADV_DIR)
            if isinstance(result,dict): self.data=result
        except Exception as e:
            self.status.setText(f'ADVANCED ANALYSIS: {e}')
            self.status.setStyleSheet('color:#f5c451;font-weight:700')
        data=getattr(self,'data',{})
        alerts=data.get('alerts', self._read_json('alerts.json',[]))
        incidents=data.get('incidents', self._read_json('incidents.json',[]))
        assets=data.get('assets', self._read_json('assets.json',[]))
        topology=data.get('topology', self._read_json('topology.json',{}))
        self._fill(self.threat_table, [[a.get('threat'),a.get('flow_id'),a.get('source'),a.get('destination'),a.get('score'),a.get('severity'),a.get('mitre_id'),a.get('evidence')] for a in alerts])
        self._fill(self.asset_table, [[a.get('ip'),a.get('scope'),', '.join(a.get('roles',[])),a.get('flows'),a.get('bytes'),a.get('unique_destinations'),', '.join(map(str,a.get('ports',[])))] for a in assets])
        edges=topology.get('edges',[]) if isinstance(topology,dict) else []
        self._fill(self.edge_table, [[e.get('source'),e.get('destination'),e.get('flows')] for e in edges])
        self._fill(self.incident_table, [[i.get('incident_id'),i.get('source'),i.get('destination'),i.get('risk_score'),i.get('severity'),', '.join(i.get('threats',[])),', '.join(m.get('id','') for m in i.get('mitre',[]))] for i in incidents])
        self._fill(self.priority, [[i.get('incident_id'),i.get('source'),i.get('destination'),i.get('risk_score'),i.get('severity'),', '.join(i.get('mitre',[]))] for i in incidents[:10]])
        self.m_alert.value.setText(str(len(alerts))); self.m_inc.value.setText(str(len(incidents))); self.m_high.value.setText(str(sum(i.get('severity') in ('HIGH','CRITICAL') for i in incidents))); self.m_assets.value.setText(str(len(assets)))
        self._summary(alerts)
        self.status.setText('SOC INTELLIGENCE ONLINE'); self.status.setStyleSheet('color:#37d67a;font-weight:700')

    def _summary(self,alerts):
        groups={}
        for a in alerts:
            k=a.get('threat','UNKNOWN'); g=groups.setdefault(k,[0,'LOW',set()]); g[0]+=1; sev=a.get('severity','LOW'); order={'LOW':1,'MEDIUM':2,'HIGH':3,'CRITICAL':4};
            if order.get(sev,0)>order.get(g[1],0): g[1]=sev
            if a.get('mitre_id'): g[2].add(a['mitre_id'])
        self._fill(self.threat_summary, [[k,v[0],v[1],', '.join(sorted(v[2]))] for k,v in sorted(groups.items())])

    def _fill(self,t,rows):
        t.setRowCount(len(rows))
        for r,row in enumerate(rows):
            for c,value in enumerate(row): t.setItem(r,c,QTableWidgetItem(str(value or '')))


class App(AdvancedSOCWindow, UniShieldWindow):
    pass


if __name__ == '__main__':
    app=QApplication(sys.argv)
    window=App()
    window.show()
    sys.exit(app.exec())
