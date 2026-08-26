from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt, QProcess, QTimer
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)


BASE_DIR = Path(__file__).resolve().parents[2]

ALERT_DIR = BASE_DIR / "data" / "alerts"
FEATURE_DIR = BASE_DIR / "data" / "features"
MODEL_DIR = BASE_DIR / "models"


STYLE = """
QMainWindow {
    background: #080d18;
}

QWidget {
    color: #e6edf7;
    font-family: "Segoe UI";
}

QFrame#Sidebar {
    background: #0d1422;
    border-right: 1px solid #202c40;
}

QFrame#TopBar {
    background: #0d1422;
    border-bottom: 1px solid #202c40;
}

QFrame#Card {
    background: #111a2b;
    border: 1px solid #22314a;
    border-radius: 12px;
}

QFrame#ThreatCard {
    background: #101a2b;
    border: 1px solid #263650;
    border-radius: 10px;
}

QLabel#Logo {
    font-size: 24px;
    font-weight: 800;
}

QLabel#PageTitle {
    font-size: 24px;
    font-weight: 700;
}

QLabel#Subtitle {
    color: #8190a8;
    font-size: 12px;
}

QLabel#MetricTitle {
    color: #8190a8;
    font-size: 11px;
    font-weight: 600;
}

QLabel#MetricValue {
    font-size: 27px;
    font-weight: 800;
}

QLabel#ThreatName {
    font-size: 14px;
    font-weight: 700;
}

QLabel#ThreatStatus {
    font-size: 11px;
    font-weight: 700;
}

QLabel#SectionTitle {
    font-size: 16px;
    font-weight: 700;
}

QPushButton#Nav {
    background: transparent;
    border: none;
    border-radius: 7px;
    padding: 11px 14px;
    text-align: left;
    color: #aab7ca;
}

QPushButton#Nav:hover {
    background: #162238;
    color: white;
}

QPushButton#NavActive {
    background: #1d4ed8;
    border: none;
    border-radius: 7px;
    padding: 11px 14px;
    text-align: left;
    color: white;
    font-weight: 700;
}

QPushButton#Primary {
    background: #2563eb;
    border: none;
    border-radius: 7px;
    padding: 10px 16px;
    color: white;
    font-weight: 700;
}

QPushButton#Primary:hover {
    background: #3477ed;
}

QPushButton#Secondary {
    background: #162238;
    border: 1px solid #2b3c58;
    border-radius: 7px;
    padding: 10px 16px;
    color: #dce6f4;
}

QPushButton#Danger {
    background: #7f1d1d;
    border: none;
    border-radius: 7px;
    padding: 10px 16px;
    color: white;
}

QTableWidget {
    background: #0d1422;
    border: 1px solid #22314a;
    border-radius: 8px;
    gridline-color: #1e2b40;
}

QHeaderView::section {
    background: #111a2b;
    color: #8291a8;
    border: none;
    padding: 9px;
    font-weight: 600;
}

QTextEdit {
    background: #080d18;
    border: 1px solid #22314a;
    border-radius: 8px;
    color: #a8f0c2;
    font-family: "Consolas";
    font-size: 12px;
}

QProgressBar {
    background: #172238;
    border: none;
    border-radius: 5px;
    height: 9px;
}

QProgressBar::chunk {
    background: #2563eb;
    border-radius: 5px;
}

QScrollArea {
    border: none;
}

QLabel#PageTitle {
    font-size: 26px;
    font-weight: 800;
}

QFrame#Card:hover, QFrame#ThreatCard:hover {
    border: 1px solid #31527e;
}

QProgressBar {
    min-height: 8px;
}
"""


MAJOR_THREATS = [
    ("DDoS", "Volumetric / Protocol DDoS"),
    ("C2", "Botnet C2 Beaconing"),
    ("DNS", "DGA / DNS Tunnelling"),
    ("TLS", "Encrypted Malware"),
    ("RECON", "Reconnaissance / Port Scan"),
    ("EXFIL", "Data Exfiltration"),
]


class MetricCard(QFrame):

    def __init__(self, title, value="0"):
        super().__init__()

        self.setObjectName("Card")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)

        title_label = QLabel(title)
        title_label.setObjectName("MetricTitle")

        self.value_label = QLabel(value)
        self.value_label.setObjectName("MetricValue")

        layout.addWidget(title_label)
        layout.addWidget(self.value_label)

    def set_value(self, value):
        self.value_label.setText(str(value))


class ThreatCard(QFrame):

    def __init__(self, short_name, title):

        super().__init__()

        self.setObjectName("ThreatCard")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)

        name = QLabel(title)
        name.setObjectName("ThreatName")

        self.status = QLabel("● CLEAR")
        self.status.setObjectName("ThreatStatus")

        self.score = QLabel("Risk score: 0")
        self.score.setStyleSheet(
            "color: #8190a8;"
        )

        layout.addWidget(name)
        layout.addSpacing(5)
        layout.addWidget(self.status)
        layout.addWidget(self.score)

        self.short_name = short_name

    def set_alert(self, score, severity):

        severity = str(severity).upper()

        if severity in ("CRITICAL", "HIGH"):

            self.status.setText(
                f"● {severity}"
            )

            self.status.setStyleSheet(
                "color: #ff5c6c; font-weight: 800;"
            )

        elif severity == "MEDIUM":

            self.status.setText(
                "● MEDIUM"
            )

            self.status.setStyleSheet(
                "color: #f5c451; font-weight: 800;"
            )

        else:

            self.status.setText(
                "● CLEAR"
            )

            self.status.setStyleSheet(
                "color: #37d67a; font-weight: 800;"
            )

        self.score.setText(
            f"Risk score: {score}"
        )


class UniShieldWindow(QMainWindow):

    def __init__(self):

        super().__init__()

        self.setWindowTitle(
            "UniShield AI — Security Operations Center"
        )

        self.resize(1500, 900)

        self.setMinimumSize(
            1200,
            750
        )

        self.setStyleSheet(STYLE)

        self.current_pcap = None
        self.process = None
        self.capture_process = None
        self.capture_output = None
        self.auto_live = False

        self.threat_cards = {}

        self.build_interface()

        self.refresh_timer = QTimer(self)

        self.refresh_timer.timeout.connect(
            self.refresh_results
        )

        self.refresh_timer.start(2000)

    # =========================================================
    # MAIN INTERFACE
    # =========================================================

    def build_interface(self):

        root = QWidget()

        self.setCentralWidget(root)

        root_layout = QHBoxLayout(root)

        root_layout.setContentsMargins(
            0,
            0,
            0,
            0
        )

        root_layout.setSpacing(0)

        root_layout.addWidget(
            self.create_sidebar()
        )

        center = QWidget()

        center_layout = QVBoxLayout(center)

        center_layout.setContentsMargins(
            0,
            0,
            0,
            0
        )

        center_layout.setSpacing(0)

        center_layout.addWidget(
            self.create_topbar()
        )

        self.stack = QStackedWidget()

        self.dashboard_page = self.create_dashboard()
        self.live_page = self.create_live_page()
        self.pcap_page = self.create_pcap_page()
        self.alert_page = self.create_alert_page()
        self.ml_page = self.create_ml_page()
        self.flow_page = self.create_flow_page()
        self.report_page = self.create_report_page()

        pages = [
            self.dashboard_page,
            self.live_page,
            self.pcap_page,
            self.alert_page,
            self.ml_page,
            self.flow_page,
            self.report_page,
        ]

        for page in pages:
            self.stack.addWidget(page)

        center_layout.addWidget(
            self.stack
        )

        root_layout.addWidget(center)

    # =========================================================
    # SIDEBAR
    # =========================================================

    def create_sidebar(self):

        sidebar = QFrame()

        sidebar.setObjectName(
            "Sidebar"
        )

        sidebar.setFixedWidth(235)

        layout = QVBoxLayout(sidebar)

        layout.setContentsMargins(
            16,
            18,
            16,
            18
        )

        logo = QLabel(
            "🛡 UniShield"
        )

        logo.setObjectName(
            "Logo"
        )

        layout.addWidget(logo)

        subtitle = QLabel(
            "AI Network Security Platform"
        )

        subtitle.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            subtitle
        )

        layout.addSpacing(28)

        self.nav_buttons = []

        navigation = [
            ("◈  Dashboard", 0),
            ("◉  Live Monitor", 1),
            ("▣  PCAP Analysis", 2),
            ("⚠  Threat Center", 3),
            ("◎  AI / ML Engine", 4),
            ("≡  Flow Explorer", 5),
            ("▤  Reports", 6),
        ]

        for text, index in navigation:

            button = QPushButton(text)

            button.setObjectName(
                "NavActive"
                if index == 0
                else "Nav"
            )

            button.clicked.connect(
                lambda checked=False,
                i=index:
                self.change_page(i)
            )

            self.nav_buttons.append(
                button
            )

            layout.addWidget(
                button
            )

        layout.addStretch()

        sensor = QLabel(
            "●  SENSOR ONLINE"
        )

        sensor.setStyleSheet(
            "color: #37d67a; font-weight: 700;"
        )

        layout.addWidget(
            sensor
        )

        read_only = QLabel(
            "🔒 READ-ONLY INGEST"
        )

        read_only.setStyleSheet(
            "color: #8190a8;"
        )

        layout.addWidget(
            read_only
        )

        return sidebar

    # =========================================================
    # TOP BAR
    # =========================================================

    def create_topbar(self):

        bar = QFrame()

        bar.setObjectName(
            "TopBar"
        )

        bar.setFixedHeight(
            62
        )

        layout = QHBoxLayout(bar)

        layout.setContentsMargins(
            20,
            8,
            20,
            8
        )

        self.top_status = QLabel(
            "SYSTEM READY"
        )

        self.top_status.setStyleSheet(
            "color: #37d67a; font-weight: 700;"
        )

        layout.addWidget(
            self.top_status
        )

        layout.addStretch()

        capture = QLabel(
            "● PASSIVE SENSOR"
        )

        capture.setStyleSheet(
            "color: #37d67a; font-weight: 700;"
        )

        layout.addWidget(
            capture
        )

        layout.addSpacing(20)

        no_decrypt = QLabel(
            "🔐 NO PAYLOAD DECRYPTION"
        )

        no_decrypt.setStyleSheet(
            "color: #8190a8;"
        )

        layout.addWidget(
            no_decrypt
        )

        layout.addSpacing(20)

        self.clock = QLabel()

        layout.addWidget(
            self.clock
        )

        timer = QTimer(self)

        timer.timeout.connect(
            self.update_clock
        )

        timer.start(1000)

        self.update_clock()

        return bar

    def update_clock(self):

        self.clock.setText(
            datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        )

    # =========================================================
    # PAGE SWITCHING
    # =========================================================

    def change_page(self, index):

        self.stack.setCurrentIndex(
            index
        )

        for i, button in enumerate(
            self.nav_buttons
        ):

            button.setObjectName(
                "NavActive"
                if i == index
                else "Nav"
            )

            button.style().unpolish(
                button
            )

            button.style().polish(
                button
            )

    # =========================================================
    # DASHBOARD
    # =========================================================

    def create_dashboard(self):
        """Advanced SOC dashboard using the real detector CSV outputs.

        The dashboard deliberately keeps the existing navigation unchanged.
        All intelligence panels live in the main dashboard area.
        """
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(18, 16, 18, 18)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(14)

        # Header
        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title = QLabel("Security Operations Center")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Passive AI network defense • live detector telemetry • read-only ingest"
        )
        subtitle.setObjectName("Subtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box)
        header.addStretch()

        self.dashboard_refresh = QPushButton("↻ Refresh")
        self.dashboard_refresh.setObjectName("Secondary")
        self.dashboard_refresh.clicked.connect(self.refresh_results)
        header.addWidget(self.dashboard_refresh)
        layout.addLayout(header)

        # Data-source strip
        source_card = QFrame()
        source_card.setObjectName("Card")
        source_layout = QHBoxLayout(source_card)
        source_layout.setContentsMargins(14, 10, 14, 10)
        self.source_status = QLabel("● LIVE SENSOR")
        self.source_status.setStyleSheet("color:#37d67a;font-weight:800;")
        self.source_path = QLabel("Source: data/alerts/*.csv")
        self.source_path.setStyleSheet("color:#9aa9c0;")
        self.last_update = QLabel("Updated: --")
        self.last_update.setStyleSheet("color:#9aa9c0;")
        source_layout.addWidget(self.source_status)
        source_layout.addSpacing(18)
        source_layout.addWidget(self.source_path)
        source_layout.addStretch()
        source_layout.addWidget(self.last_update)
        layout.addWidget(source_card)

        # KPI cards
        metrics = QGridLayout()
        metrics.setHorizontalSpacing(10)
        self.flow_metric = MetricCard("FLOWS ANALYZED")
        self.alert_metric = MetricCard("TOTAL ALERTS")
        self.critical_metric = MetricCard("HIGH / CRITICAL")
        self.ml_metric = MetricCard("ML PREDICTIONS")
        self.latency_metric = MetricCard("DETECTION LATENCY", "< 1 sec")
        self.rate_metric = MetricCard("ACTIVE FLOWS")
        cards = [
            self.flow_metric, self.alert_metric, self.critical_metric,
            self.ml_metric, self.latency_metric, self.rate_metric,
        ]
        for i, card in enumerate(cards):
            metrics.addWidget(card, 0, i)
        layout.addLayout(metrics)

        # Threat overview - six detector cards, no extra sidebar widgets.
        threat_title = QLabel("Threat Overview")
        threat_title.setObjectName("SectionTitle")
        layout.addWidget(threat_title)

        threat_grid = QGridLayout()
        threat_grid.setHorizontalSpacing(10)
        threat_grid.setVerticalSpacing(10)
        for index, (short, name) in enumerate(MAJOR_THREATS):
            card = ThreatCard(short, name)
            self.threat_cards[short] = card
            threat_grid.addWidget(card, index // 3, index % 3)
        layout.addLayout(threat_grid)

        # Main intelligence area
        intelligence = QGridLayout()
        intelligence.setHorizontalSpacing(12)
        intelligence.setVerticalSpacing(12)

        # Severity distribution
        severity_card = QFrame()
        severity_card.setObjectName("Card")
        sev_layout = QVBoxLayout(severity_card)
        sev_title = QLabel("Alert Severity")
        sev_title.setObjectName("SectionTitle")
        sev_layout.addWidget(sev_title)
        sev_sub = QLabel("Current detector output")
        sev_sub.setObjectName("Subtitle")
        sev_layout.addWidget(sev_sub)

        self.severity_labels = {}
        self.severity_bars = {}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            row = QHBoxLayout()
            label = QLabel(sev)
            label.setFixedWidth(78)
            value = QLabel("0")
            value.setFixedWidth(38)
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setTextVisible(False)
            self.severity_labels[sev] = value
            self.severity_bars[sev] = bar
            row.addWidget(label)
            row.addWidget(bar)
            row.addWidget(value)
            sev_layout.addLayout(row)
        sev_layout.addStretch()
        intelligence.addWidget(severity_card, 0, 0)

        # Recent alerts
        recent_card = QFrame()
        recent_card.setObjectName("Card")
        recent_layout = QVBoxLayout(recent_card)
        recent_header = QHBoxLayout()
        recent_title = QLabel("Recent Alerts")
        recent_title.setObjectName("SectionTitle")
        self.recent_count = QLabel("0 events")
        self.recent_count.setObjectName("Subtitle")
        recent_header.addWidget(recent_title)
        recent_header.addStretch()
        recent_header.addWidget(self.recent_count)
        recent_layout.addLayout(recent_header)

        self.recent_table = QTableWidget()
        self.setup_table(
            self.recent_table,
            ["Threat", "Source", "Destination", "Score", "Severity"]
        )
        self.recent_table.setMaximumHeight(245)
        recent_layout.addWidget(self.recent_table)
        intelligence.addWidget(recent_card, 0, 1, 2, 1)

        # Top talkers
        talker_card = QFrame()
        talker_card.setObjectName("Card")
        talker_layout = QVBoxLayout(talker_card)
        talker_title = QLabel("Top Talkers")
        talker_title.setObjectName("SectionTitle")
        talker_layout.addWidget(talker_title)
        self.top_talkers = QTableWidget()
        self.setup_table(
            self.top_talkers,
            ["Source", "Flows", "Bytes", "Packets"]
        )
        talker_layout.addWidget(self.top_talkers)
        intelligence.addWidget(talker_card, 1, 0)

        layout.addLayout(intelligence)

        # Analysis controls
        action = QFrame()
        action.setObjectName("Card")
        action_layout = QVBoxLayout(action)
        action_header = QHBoxLayout()
        action_title = QLabel("PCAP Security Analysis")
        action_title.setObjectName("SectionTitle")
        action_header.addWidget(action_title)
        action_header.addStretch()
        self.analysis_mode = QLabel("READ-ONLY • NO PAYLOAD DECRYPTION")
        self.analysis_mode.setStyleSheet("color:#8190a8;font-weight:600;")
        action_header.addWidget(self.analysis_mode)
        action_layout.addLayout(action_header)

        self.selected_file = QLabel("No PCAP selected")
        self.selected_file.setObjectName("Subtitle")
        action_layout.addWidget(self.selected_file)

        buttons = QHBoxLayout()
        browse = QPushButton("📂 Select PCAP")
        browse.setObjectName("Primary")
        browse.clicked.connect(self.select_pcap)
        analyze = QPushButton("▶ Start Analysis")
        analyze.setObjectName("Primary")
        analyze.clicked.connect(self.start_analysis)
        buttons.addWidget(browse)
        buttons.addWidget(analyze)
        buttons.addStretch()
        action_layout.addLayout(buttons)
        self.progress = QProgressBar()
        self.progress.setValue(0)
        action_layout.addWidget(self.progress)
        layout.addWidget(action)

        # Timeline
        timeline_card = QFrame()
        timeline_card.setObjectName("Card")
        timeline_layout = QVBoxLayout(timeline_card)
        timeline_title = QLabel("Threat Timeline")
        timeline_title.setObjectName("SectionTitle")
        timeline_layout.addWidget(timeline_title)
        self.timeline_table = QTableWidget()
        self.setup_table(
            self.timeline_table,
            ["Time", "Threat", "Flow", "Source", "Severity"]
        )
        self.timeline_table.setMaximumHeight(230)
        timeline_layout.addWidget(self.timeline_table)
        layout.addWidget(timeline_card)

        # Console
        console_card = QFrame()
        console_card.setObjectName("Card")
        console_layout = QVBoxLayout(console_card)
        console_title = QLabel("Analysis Console")
        console_title.setObjectName("SectionTitle")
        console_layout.addWidget(console_title)
        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setMinimumHeight(120)
        console_layout.addWidget(self.console)
        layout.addWidget(console_card)

        scroll.setWidget(content)
        outer.addWidget(scroll)
        return page

    # =========================================================
    # LIVE PAGE
    # =========================================================

    def create_live_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "Live Monitor"
        )

        title.setObjectName(
            "PageTitle"
        )

        layout.addWidget(
            title
        )

        subtitle = QLabel(
            "Live Wi-Fi capture and automated security analysis"
        )

        subtitle.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            subtitle
        )

        # =========================================================
        # LIVE SENSOR CONTROLS
        # =========================================================

        controls_card = QFrame()

        controls_card.setObjectName(
            "Card"
        )

        controls_layout = QHBoxLayout(
            controls_card
        )

        live_button = QPushButton(
            "▶ START LIVE SENSOR"
        )

        live_button.setObjectName(
            "PrimaryButton"
        )

        live_button.clicked.connect(
            self.start_live_capture
        )

        controls_layout.addWidget(
            live_button
        )

        stop_button = QPushButton(
            "■ STOP SENSOR"
        )

        stop_button.setObjectName(
            "SecondaryButton"
        )

        stop_button.clicked.connect(
            self.stop_live_capture
        )

        controls_layout.addWidget(
            stop_button
        )

        controls_layout.addStretch()

        layout.addWidget(
            controls_card
        )

        layout.addSpacing(15)

        # =========================================================
        # STATUS
        # =========================================================

        status_card = QFrame()

        status_card.setObjectName(
            "Card"
        )

        status_layout = QHBoxLayout(
            status_card
        )

        self.live_status = QLabel(
            "● WAITING"
        )

        self.live_status.setStyleSheet(
            "color: #8190a8; font-weight: 700;"
        )

        status_layout.addWidget(
            self.live_status
        )

        status_layout.addStretch()

        status_layout.addWidget(
            QLabel(
                "Mode: READ-ONLY"
            )
        )

        layout.addWidget(
            status_card
        )

        layout.addSpacing(15)

        # =========================================================
        # LIVE TABLE
        # =========================================================

        table_card = QFrame()

        table_card.setObjectName(
            "Card"
        )

        table_layout = QVBoxLayout(
            table_card
        )

        table_title = QLabel(
            "Live Security Events"
        )

        table_title.setObjectName(
            "SectionTitle"
        )

        table_layout.addWidget(
            table_title
        )

        self.live_table = QTableWidget()

        self.live_table.setColumnCount(
            8
        )

        self.live_table.setHorizontalHeaderLabels(
            [
                "Time",
                "Flow",
                "Threat",
                "Source",
                "Destination",
                "Confidence",
                "Severity",
                "Evidence",
            ]
        )

        self.live_table.setEditTriggers(
            QTableWidget.NoEditTriggers
        )

        self.live_table.setSelectionBehavior(
            QTableWidget.SelectRows
        )

        self.live_table.setAlternatingRowColors(
            True
        )

        header = self.live_table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeToContents
        )

        header.setStretchLastSection(
            True
        )

        table_layout.addWidget(
            self.live_table
        )

        layout.addWidget(
            table_card
        )

        return page

    # =========================================================
    # PCAP PAGE
    # =========================================================

    def create_pcap_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "PCAP Investigation"
        )

        title.setObjectName(
            "PageTitle"
        )

        layout.addWidget(
            title
        )

        info = QLabel(
            "Replay packet captures through the "
            "read-only detection pipeline."
        )

        info.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            info
        )

        layout.addSpacing(20)

        browse = QPushButton(
            "📂 Choose PCAP / PCAPNG"
        )

        browse.setObjectName(
            "Primary"
        )

        browse.clicked.connect(
            self.select_pcap
        )

        layout.addWidget(
            browse
        )

        self.pcap_label = QLabel(
            "No file selected"
        )

        self.pcap_label.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            self.pcap_label
        )

        analyze = QPushButton(
            "▶ Analyze Capture"
        )

        analyze.setObjectName(
            "Primary"
        )

        analyze.clicked.connect(
            self.start_analysis
        )

        layout.addWidget(
            analyze
        )

        layout.addSpacing(20)

        self.pcap_info = QTableWidget()

        self.setup_table(
            self.pcap_info,
            [
                "Property",
                "Value"
            ]
        )

        layout.addWidget(
            self.pcap_info
        )

        return page

    # =========================================================
    # ALERT PAGE
    # =========================================================

    def create_alert_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "Threat Center"
        )

        title.setObjectName(
            "PageTitle"
        )

        layout.addWidget(
            title
        )

        subtitle = QLabel(
            "Standardized security alerts and evidence"
        )

        subtitle.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            subtitle
        )

        layout.addSpacing(15)

        self.alert_table = QTableWidget()

        self.setup_table(
            self.alert_table,
            [
                "Timestamp",
                "Flow ID",
                "Threat",
                "Source",
                "Destination",
                "Confidence",
                "Severity",
                "Evidence",
            ]
        )

        layout.addWidget(
            self.alert_table
        )

        return page

    # =========================================================
    # ML PAGE
    # =========================================================

    def create_ml_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "AI / ML Engine"
        )

        title.setObjectName(
            "PageTitle"
        )

        layout.addWidget(
            title
        )

        subtitle = QLabel(
            "Machine-learning inference and model health"
        )

        subtitle.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            subtitle
        )

        layout.addSpacing(20)

        grid = QGridLayout()

        self.model_status = MetricCard(
            "MODEL STATUS",
            "READY"
        )

        self.model_predictions = MetricCard(
            "PREDICTIONS",
            "0"
        )

        self.model_confidence = MetricCard(
            "LATEST CONFIDENCE",
            "0%"
        )

        self.model_features = MetricCard(
            "FEATURES",
            "33"
        )

        grid.addWidget(
            self.model_status,
            0,
            0
        )

        grid.addWidget(
            self.model_predictions,
            0,
            1
        )

        grid.addWidget(
            self.model_confidence,
            0,
            2
        )

        grid.addWidget(
            self.model_features,
            0,
            3
        )

        layout.addLayout(
            grid
        )

        layout.addSpacing(20)

        model_card = QFrame()

        model_card.setObjectName(
            "Card"
        )

        model_layout = QVBoxLayout(
            model_card
        )

        model_layout.addWidget(
            QLabel(
                "Detection Philosophy"
            )
        )

        model_layout.addWidget(
            QLabel(
                "ML inference is combined with "
                "network-flow indicators and "
                "detector evidence."
            )
        )

        model_layout.addSpacing(10)

        model_layout.addWidget(
            QLabel(
                "Encrypted sessions: metadata only"
            )
        )

        model_layout.addWidget(
            QLabel(
                "Payload decryption: DISABLED"
            )
        )

        model_layout.addWidget(
            QLabel(
                "Network response actions: DISABLED"
            )
        )

        layout.addWidget(
            model_card
        )

        layout.addStretch()

        return page

    # =========================================================
    # FLOW PAGE
    # =========================================================

    def create_flow_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "Flow Explorer"
        )

        title.setObjectName(
            "PageTitle"
        )

        layout.addWidget(
            title
        )

        subtitle = QLabel(
            "Inspect extracted network-flow metadata"
        )

        subtitle.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            subtitle
        )

        layout.addSpacing(15)

        self.flow_table = QTableWidget()

        self.setup_table(
            self.flow_table,
            [
                "Flow ID",
                "Source",
                "Destination",
                "Protocol",
                "Packets",
                "Bytes",
                "Packets/sec",
                "Bytes/sec",
            ]
        )

        layout.addWidget(
            self.flow_table
        )

        return page

    # =========================================================
    # REPORT PAGE
    # =========================================================

    def create_report_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "Security Reports"
        )

        title.setObjectName(
            "PageTitle"
        )

        layout.addWidget(
            title
        )

        subtitle = QLabel(
            "Generate an overview from the latest analysis."
        )

        subtitle.setObjectName(
            "Subtitle"
        )

        layout.addWidget(
            subtitle
        )

        layout.addSpacing(20)

        self.report_text = QTextEdit()

        self.report_text.setReadOnly(
            True
        )

        layout.addWidget(
            self.report_text
        )

        button = QPushButton(
            "↻ Generate Report"
        )

        button.setObjectName(
            "Primary"
        )

        button.clicked.connect(
            self.generate_report
        )

        layout.addWidget(
            button
        )

        return page

    # =========================================================
    # TABLE SETUP
    # =========================================================

    def setup_table(
        self,
        table,
        headers
    ):

        table.setColumnCount(
            len(headers)
        )

        table.setHorizontalHeaderLabels(
            headers
        )

        table.setAlternatingRowColors(
            False
        )

        table.setSelectionBehavior(
            QTableWidget.SelectRows
        )

        table.verticalHeader().setVisible(
            False
        )

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )

    # =========================================================
    # FILE SELECTION
    # =========================================================

    def select_pcap(self):

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select PCAP",
            str(BASE_DIR / "data" / "pcap"),
            "Packet Captures (*.pcap *.pcapng);;All Files (*)"
        )

        if not file_path:
            return

        self.current_pcap = Path(
            file_path
        )

        self.selected_file.setText(
            str(self.current_pcap)
        )

        self.pcap_label.setText(
            str(self.current_pcap)
        )

        self.top_status.setText(
            "PCAP SELECTED"
        )

        self.top_status.setStyleSheet(
            "color: #f5c451; font-weight: 700;"
        )

        self.update_pcap_info()

    # =========================================================
    # PCAP INFO
    # =========================================================

    def update_pcap_info(self):

        if not self.current_pcap:
            return

        rows = [
            ("Filename", self.current_pcap.name),
            ("Path", str(self.current_pcap)),
            (
                "Size",
                f"{self.current_pcap.stat().st_size:,} bytes"
            ),
            ("Mode", "READ-ONLY"),
            ("Payload decryption", "DISABLED"),
            ("Network response", "DISABLED"),
        ]

        self.pcap_info.setRowCount(
            len(rows)
        )

        for row, (key, value) in enumerate(
            rows
        ):

            self.pcap_info.setItem(
                row,
                0,
                QTableWidgetItem(key)
            )

            self.pcap_info.setItem(
                row,
                1,
                QTableWidgetItem(value)
            )

    # =========================================================
    # START ANALYSIS
    # =========================================================
    # =========================================================
# LIVE SENSOR
# =========================================================

    def start_live_capture(self):
        """
        Start a passive Wi-Fi capture using the automatic
        Npcap interface selection.
        """

        if self.capture_process:
            return

        if self.process:
            QMessageBox.information(
                self,
                "Analysis Running",
                "UniShield is already analyzing a capture."
            )
            return
        self.auto_live = True

        live_dir = BASE_DIR / "data" / "pcap" / "live"
        live_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        self.capture_output = (
            live_dir / f"live_{timestamp}.pcap"
        )

        self.auto_live = True

        self.console.append("")
        self.console.append(
            "[UniShield] Starting live Wi-Fi sensor..."
        )
        self.console.append(
            "[UniShield] Automatically selecting Wi-Fi/Npcap interface..."
        )

        self.live_status.setText(
            "● CAPTURING NETWORK"
        )

        self.live_status.setStyleSheet(
            "color: #37d67a; font-weight: 700;"
        )

        self.top_status.setText(
            "LIVE SENSOR ACTIVE"
        )

        self.top_status.setStyleSheet(
            "color: #37d67a; font-weight: 700;"
        )

        self.capture_process = QProcess(self)

        self.capture_process.readyReadStandardOutput.connect(
            self.read_capture_stdout
        )

        self.capture_process.readyReadStandardError.connect(
            self.read_capture_stderr
        )

        self.capture_process.finished.connect(
            self.capture_finished
        )

        python = sys.executable

        self.capture_process.start(
            python,
            [
                str(BASE_DIR / "app" / "network_capture.py"),
                "--auto",
                "--duration",
                "30",
                "--output",
                str(self.capture_output),
            ]
        )


    def read_capture_stdout(self):
    
        if not self.capture_process:
            return
    
        data = self.capture_process.readAllStandardOutput()
    
        text = bytes(data).decode(
            errors="ignore"
        )
    
        if text.strip():
            self.console.append(
                text.rstrip()
            )
    
    
    def read_capture_stderr(self):
    
        if not self.capture_process:
            return
    
        data = self.capture_process.readAllStandardError()
    
        text = bytes(data).decode(
            errors="ignore"
        )
    
        if text.strip():
            self.console.append(
                "[CAPTURE ERROR] " + text.rstrip()
            )
    
    
    def capture_finished(
        self,
        exit_code,
        exit_status
    ):

        self.capture_process = None

        if exit_code != 0:

            self.auto_live = False

            self.live_status.setText(
                "● CAPTURE FAILED"
            )

            self.live_status.setStyleSheet(
                "color: #ff5c6c; font-weight: 700;"
            )

            self.console.append(
                "[UniShield] Live capture failed."
            )

            return

        self.console.append(
            "[UniShield] Live capture completed."
        )

        self.console.append(
            f"[UniShield] PCAP: {self.capture_output}"
        )

        if not self.capture_output:
            return

        if not self.capture_output.exists():

            self.console.append(
                "[UniShield] ERROR: PCAP file was not created."
            )

            return

        self.current_pcap = self.capture_output

        self.console.append(
            "[UniShield] Starting automatic security analysis..."
        )

        self.start_analysis()


    def stop_live_capture(self):

        self.auto_live = False

        if self.capture_process:

            self.capture_process.kill()

            self.capture_process.waitForFinished(
                2000
            )

            self.capture_process = None

        self.live_status.setText(
            "● SENSOR STOPPED"
        )

        self.live_status.setStyleSheet(
            "color: #8295b2; font-weight: 700;"
        )

        self.top_status.setText(
            "SYSTEM READY"
        )

        self.top_status.setStyleSheet(
            "color: #37d67a; font-weight: 700;"
        )
    def start_analysis(self):

        if not self.current_pcap:

            QMessageBox.warning(
                self,
                "PCAP Required",
                "Select a PCAP file first."
            )

            return

        if self.process:

            QMessageBox.information(
                self,
                "Analysis Running",
                "UniShield is already analyzing a capture."
            )

            return

        self.progress.setValue(
            5
        )

        self.console.clear()

        self.console.append(
            "[UniShield] Starting read-only analysis..."
        )

        self.console.append(
            f"[UniShield] PCAP: {self.current_pcap}"
        )

        self.live_status.setText(
            "● ANALYZING"
        )

        self.live_status.setStyleSheet(
            "color: #f5c451; font-weight: 700;"
        )

        self.top_status.setText(
            "ANALYSIS RUNNING"
        )

        self.top_status.setStyleSheet(
            "color: #f5c451; font-weight: 700;"
        )

        self.process = QProcess(
            self
        )

        self.process.readyReadStandardOutput.connect(
            self.read_stdout
        )

        self.process.readyReadStandardError.connect(
            self.read_stderr
        )

        self.process.finished.connect(
            self.analysis_finished
        )

        python = sys.executable

        self.process.start(
            python,
            [
                "-m",
                "app.main",
                "--pcap",
                str(self.current_pcap),
            ]
        )

    # =========================================================
    # PROCESS OUTPUT
    # =========================================================

    def read_stdout(self):

        if not self.process:
            return

        data = self.process.readAllStandardOutput()

        text = bytes(data).decode(
            errors="ignore"
        )

        if not text:
            return

        self.console.append(
            text.rstrip()
        )

        progress_map = {
            "[1/7]": 15,
            "[2/7]": 30,
            "[3/7]": 45,
            "[4/7]": 60,
            "[5/7]": 72,
            "[6/7]": 84,
            "[7/7]": 94,
        }

        for marker, value in progress_map.items():

            if marker in text:

                self.progress.setValue(
                    value
                )

                break

    def read_stderr(self):

        if not self.process:
            return

        data = self.process.readAllStandardError()

        text = bytes(data).decode(
            errors="ignore"
        )

        if text.strip():

            self.console.append(
                "[ERROR] " + text.rstrip()
            )

    # =========================================================
    # ANALYSIS FINISHED
    # =========================================================

    def analysis_finished(
        self,
        exit_code,
        exit_status
    ):
        self.process = None

        if exit_code == 0:

            self.progress.setValue(100)

            self.live_status.setText(
                "● ANALYSIS COMPLETE"
            )

            self.live_status.setStyleSheet(
                "color: #37d67a; font-weight: 700;"
            )

            self.top_status.setText(
                "SYSTEM READY"
            )

            self.top_status.setStyleSheet(
                "color: #37d67a; font-weight: 700;"
            )

            self.console.append("")
            self.console.append(
                "[UniShield] Analysis completed successfully."
            )

            # Reload all detector/ML results into the GUI.
            self.refresh_results()

            # -------------------------------------------------
            # CONTINUOUS LIVE MONITORING
            # -------------------------------------------------
            if self.auto_live:

                self.console.append("")
                self.console.append(
                    "[UniShield] Analysis finished."
                )

                self.console.append(
                    "[UniShield] Starting next live capture..."
                )

                # Small pause between analysis and next capture.
                QTimer.singleShot(
                    1500,
                    self.start_live_capture
                )

        else:

            self.live_status.setText(
                "● ANALYSIS FAILED"
            )

            self.live_status.setStyleSheet(
                "color: #ff5c6c; font-weight: 700;"
            )

            self.top_status.setText(
                "ANALYSIS ERROR"
            )

            self.top_status.setStyleSheet(
                "color: #ff5c6c; font-weight: 700;"
            )

            self.console.append("")
            self.console.append(
                "[UniShield] Analysis process failed."
            )

            self.console.append(
                f"[UniShield] Exit code: {exit_code}"
            )

            # Do not start another capture after a failed analysis.
            self.auto_live = False

            QMessageBox.critical(
                self,
                "UniShield Error",
                "The analysis process failed. "
                "Check the console for details."
            )
        # =========================================================
        # RESULT LOADING
        # =========================================================

    def read_csv(
        self,
        filename
    ):

        path = ALERT_DIR / filename

        if not path.exists():
            return []

        try:

            with open(
                path,
                "r",
                encoding="utf-8",
                newline=""
            ) as file:

                return list(
                    csv.DictReader(file)
                )

        except Exception:

            return []

    def find_csv(
        self,
        names
    ):

        for name in names:

            path = ALERT_DIR / name

            if path.exists():
                return self.read_csv(
                    name
                )

        return []

    # =========================================================
    # REFRESH DASHBOARD
    # =========================================================
    def find_csv(self, names):
        """
        Find the first available CSV from the supplied names.

        Searches both the alerts and features directories.
        Returns an empty list if none exists.
        """

        if isinstance(names, str):
            names = [names]

        search_dirs = [
            ALERT_DIR,
            FEATURE_DIR,
        ]

        for name in names:

            filename = str(name)

            for directory in search_dirs:

                path = directory / filename

                if path.exists() and path.is_file():

                    try:
                        return self.read_csv(path)

                    except Exception as exc:
                        print(
                            f"[UniShield] Failed reading {path}: {exc}"
                        )

        return []
    def refresh_results(self):

        feature_rows = self.find_csv(
            [
                "features.csv",
                "feature_results.csv",
            ]
        )

        ml_rows = self.find_csv(
            [
                "ml_predictions.csv",
                "predictions.csv",
            ]
        )

        detector_files = {
            "DDoS": [
                "ddos_results.csv",
                "ddos.csv",
            ],
            "C2": [
                "beacon_results.csv",
                "beacon.csv",
            ],
            "DNS": [
                "dns_results.csv",
                "dns.csv",
            ],
            "TLS": [
                "encrypted_results.csv",
                "encrypted.csv",
            ],
            "RECON": [
                "recon_results.csv",
                "recon.csv",
            ],
            "EXFIL": [
                "exfiltration_results.csv",
                "exfiltration.csv",
            ],
        }

        all_alerts = []

        for threat, filenames in detector_files.items():

            rows = self.find_csv(
                filenames
            )

            best_score = 0
            best_severity = "LOW"

            for row in rows:

                try:

                    score = float(
                        row.get(
                            "risk_score",
                            0
                        )
                    )

                except Exception:

                    score = 0

                severity = str(
                    row.get(
                        "severity",
                        "LOW"
                    )
                )

                if score > best_score:

                    best_score = score
                    best_severity = severity

                if (
                    score > 0
                    or severity.upper()
                    not in (
                        "LOW",
                        "NONE",
                    )
                ):

                    all_alerts.append(
                        {
                            "timestamp":
                                row.get(
                                    "timestamp",
                                    datetime.now().isoformat(
                                        timespec="seconds"
                                    )
                                ),
                            "flow_id":
                                row.get(
                                    "flow_id",
                                    "-"
                                ),
                            "threat":
                                threat,
                            "source":
                                row.get(
                                    "source_ip",
                                    "-"
                                ),
                            "destination":
                                row.get(
                                    "destination_ip",
                                    "-"
                                ),
                            "confidence":
                                row.get(
                                    "confidence",
                                    row.get(
                                        "risk_score",
                                        "0"
                                    )
                                ),
                            "severity":
                                severity,
                            "evidence":
                                row.get(
                                    "evidence",
                                    ""
                                ),
                        }
                    )

            if threat in self.threat_cards:

                self.threat_cards[
                    threat
                ].set_alert(
                    best_score,
                    best_severity
                )

        # Metrics

        self.flow_metric.set_value(
            len(feature_rows)
        )

        self.alert_metric.set_value(
            len(all_alerts)
        )

        critical_high = sum(
            1
            for row in all_alerts
            if str(
                row["severity"]
            ).upper()
            in (
                "CRITICAL",
                "HIGH",
            )
        )

        self.critical_metric.set_value(
            critical_high
        )

        self.ml_metric.set_value(
            len(ml_rows)
        )

        self.latency_metric.set_value(
            "< 1 sec"
        )

        self.rate_metric.set_value(
            f"{len(feature_rows)} flows"
        )

        self.model_predictions.set_value(
            len(ml_rows)
        )

        if ml_rows:

            latest = ml_rows[-1]

            confidence = latest.get(
                "ml_confidence",
                latest.get(
                    "confidence",
                    "0"
                )
            )

            prediction = latest.get(
                "ml_prediction",
                latest.get(
                    "prediction",
                    "UNKNOWN"
                )
            )

            self.model_confidence.set_value(
                str(confidence)
            )

            self.model_status.set_value(
                str(prediction)
            )

        self.populate_alerts(
            all_alerts
        )

        self.populate_flows(
            feature_rows
        )

        self.populate_live(
            all_alerts
        )

        self.update_dashboard_panels(
            all_alerts,
            feature_rows
        )

        # =========================================================
        # ALERT TABLE
        # =========================================================

    def populate_alerts(
        self,
        rows
    ):

        self.alert_table.setRowCount(
            len(rows)
        )

        for r, row in enumerate(
            rows
        ):

            values = [
                row["timestamp"],
                row["flow_id"],
                row["threat"],
                row["source"],
                row["destination"],
                row["confidence"],
                row["severity"],
                row["evidence"],
            ]

            for c, value in enumerate(
                values
            ):

                self.alert_table.setItem(
                    r,
                    c,
                    QTableWidgetItem(
                        str(value)
                    )
                )

        # =========================================================
        # FLOW TABLE
        # =========================================================

    def populate_flows(
        self,
        rows
    ):

        self.flow_table.setRowCount(
            len(rows)
        )

        columns = [
            "flow_id",
            "source_ip",
            "destination_ip",
            "protocol",
            "total_packets",
            "total_bytes",
            "packets_per_second",
            "bytes_per_second",
        ]

        for r, row in enumerate(
            rows
        ):

            for c, key in enumerate(
                columns
            ):

                value = row.get(
                    key,
                    "-"
                )

                self.flow_table.setItem(
                    r,
                    c,
                    QTableWidgetItem(
                        str(value)
                    )
                )

        # =========================================================
        # LIVE TABLE
        # =========================================================

    def populate_live(
        self,
        rows
    ):

        self.live_table.setRowCount(
            len(rows)
        )

        for r, row in enumerate(
            rows
        ):

            values = [
                row["timestamp"],
                row["flow_id"],
                row["source"],
                row["destination"],
                "IP",
                row["threat"],
                row["confidence"],
                row["severity"],
            ]

            for c, value in enumerate(
                values
            ):

                self.live_table.setItem(
                    r,
                    c,
                    QTableWidgetItem(
                        str(value)
                    )
                )

        # =========================================================
        # DASHBOARD INTELLIGENCE HELPERS
        # =========================================================

    def update_dashboard_panels(self, all_alerts, feature_rows):
        """Populate dashboard-only intelligence panels from real CSV data."""
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for row in all_alerts:
            sev = str(row.get("severity", "LOW")).upper()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        total = max(sum(severity_counts.values()), 1)
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            count = severity_counts.get(sev, 0)
            self.severity_labels[sev].setText(str(count))
            self.severity_bars[sev].setValue(int((count / total) * 100))

        recent = list(reversed(all_alerts))[:8]
        self.recent_table.setRowCount(len(recent))
        for r, row in enumerate(recent):
            values = [
                row.get("threat", "-"),
                row.get("source", "-"),
                row.get("destination", "-"),
                row.get("confidence", "0"),
                row.get("severity", "LOW"),
            ]
            for c, value in enumerate(values):
                self.recent_table.setItem(r, c, QTableWidgetItem(str(value)))
        self.recent_count.setText(f"{len(all_alerts)} events")

        # Aggregate top talkers from the real feature CSV.
        talkers = {}
        for row in feature_rows:
            src = row.get("source_ip", "-")
            try:
                packets = float(row.get("total_packets", 0) or 0)
            except Exception:
                packets = 0
            try:
                bytes_count = float(row.get("total_bytes", 0) or 0)
            except Exception:
                bytes_count = 0
            item = talkers.setdefault(src, {"flows": 0, "bytes": 0, "packets": 0})
            item["flows"] += 1
            item["bytes"] += bytes_count
            item["packets"] += packets

        ranked = sorted(talkers.items(), key=lambda x: x[1]["bytes"], reverse=True)[:6]
        self.top_talkers.setRowCount(len(ranked))
        for r, (src, data) in enumerate(ranked):
            values = [
                src,
                data["flows"],
                f'{data["bytes"]:,.0f}',
                f'{data["packets"]:,.0f}',
            ]
            for c, value in enumerate(values):
                self.top_talkers.setItem(r, c, QTableWidgetItem(str(value)))

        timeline = sorted(all_alerts, key=lambda x: str(x.get("timestamp", "")), reverse=True)[:8]
        self.timeline_table.setRowCount(len(timeline))
        for r, row in enumerate(timeline):
            values = [
                row.get("timestamp", "-"),
                row.get("threat", "-"),
                row.get("flow_id", "-"),
                row.get("source", "-"),
                row.get("severity", "LOW"),
            ]
            for c, value in enumerate(values):
                self.timeline_table.setItem(r, c, QTableWidgetItem(str(value)))

        self.last_update.setText(
            f"Updated: {datetime.now().strftime('%H:%M:%S')}"
        )

    # =========================================================
    # REPORT
    # =========================================================

    def generate_report(self):

        feature_rows = self.find_csv(
            [
                "features.csv",
                "feature_results.csv",
            ]
        )

        ml_rows = self.find_csv(
            [
                "ml_predictions.csv",
                "predictions.csv",
            ]
        )

        report = []

        report.append(
            "UNISHIELD AI SECURITY REPORT"
        )

        report.append(
            "=" * 70
        )

        report.append(
            f"Generated: {datetime.now().isoformat(timespec='seconds')}"
        )

        report.append(
            "Mode: Passive / Read-only"
        )

        report.append(
            "Payload decryption: Disabled"
        )

        report.append(
            ""
        )

        report.append(
            f"Flows analyzed: {len(feature_rows)}"
        )

        report.append(
            f"ML predictions: {len(ml_rows)}"
        )

        report.append(
            ""
        )

        report.append(
            "MAJOR THREAT STATUS"
        )

        report.append(
            "-" * 70
        )

        for short, name in MAJOR_THREATS:

            card = self.threat_cards[
                short
            ]

            report.append(
                f"{name}: "
                f"{card.status.text()} "
                f"({card.score.text()})"
            )

        report.append(
            ""
        )

        report.append(
            "The system observes traffic passively "
            "and produces security intelligence without "
            "sending traffic back to the monitored network."
        )

        self.report_text.setPlainText(
            "\n".join(report)
        )


def main():

    app = QApplication(
    sys.argv
    )

    app.setApplicationName(
    "UniShield AI"
    )

    window = UniShieldWindow()

    window.show()

    sys.exit(
    app.exec()
    )


if __name__ == "__main__":
    main()