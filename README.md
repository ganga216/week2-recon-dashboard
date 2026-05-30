# 🔍 Intelligent Network Recon Dashboard

An intelligent cybersecurity reconnaissance and vulnerability assessment platform built using **Python, Nmap, Streamlit, Pandas, and Plotly**. The project automates network scanning, risk analysis, vulnerability intelligence, attack surface assessment, and security reporting through an interactive dashboard.

---

## 🚀 Features

### Network Reconnaissance

* Automated Nmap-based scanning
* Port discovery
* Service enumeration
* Scan result export to JSON

### Risk Analysis Engine

* Severity classification
* Risk scoring
* Security recommendations
* Overall risk assessment

### Vulnerability Intelligence

* CVE mapping for detected services
* Vulnerability descriptions
* Security context enrichment

### Attack Surface Analysis

* Exposure scoring
* Exposure level classification
* Security recommendation engine
* Attack surface reporting

### Interactive Dashboard

* Streamlit-based UI
* Scan result visualization
* Risk distribution charts
* Service distribution analytics
* Vulnerability insights
* Attack surface metrics

### Report Generation

* JSON reports
* CSV reports
* TXT reports
* Downloadable assessment results

---

## 🏗️ Project Architecture

```text
Target
   ↓
Nmap Scanner
   ↓
Scan Results
   ↓
Risk Analysis Engine
   ↓
Vulnerability Intelligence
   ↓
Attack Surface Analysis
   ↓
Report Generator
   ↓
Streamlit Dashboard
```

---

## 📂 Project Structure

```text
week2-recon-dashboard/

├── dashboard/
│   └── app.py
│
├── scanner/
│   ├── __init__.py
│   └── nmap_scan.py
│
├── risk_engine/
│   ├── scoring.py
│   └── attack_surface.py
│
├── reports/
│   ├── generate_report.py
│   ├── report.json
│   ├── report.csv
│   └── report.txt
│
├── utils/
│   ├── __init__.py
│   └── vulnerability_db.py
│
├── data/
│   └── scan_results.json
│
├── requirements.txt
└── README.md
```

---

## ⚙️ Installation

### Clone Repository

```bash
git clone https://github.com/ganga216/week2-recon-dashboard.git
cd week2-recon-dashboard
```

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Install Nmap

Download and install Nmap:

https://nmap.org/download.html

Verify installation:

```bash
nmap --version
```

---

## ▶️ Usage

### Run Network Scan

```bash
python scanner/nmap_scan.py
```

### Generate Reports

```bash
python -m reports.generate_report
```

### Run Attack Surface Analysis

```bash
python risk_engine/attack_surface.py
```

### Launch Dashboard

```bash
streamlit run dashboard/app.py
```

---

## 📊 Dashboard Capabilities

* Total Findings
* Open Ports
* Overall Severity
* Attack Surface Score
* Exposure Level
* Risk Distribution
* Service Distribution
* Vulnerability Intelligence
* Security Recommendations
* Downloadable Reports

---

## 🛠️ Technology Stack

* Python
* Nmap
* Streamlit
* Pandas
* Plotly
* JSON
* Git
* GitHub

---

## 🎯 Learning Outcomes

This project demonstrates practical skills in:

* Network Reconnaissance
* Vulnerability Assessment
* Risk Analysis
* Security Reporting
* Attack Surface Management
* Dashboard Development
* Python Automation

---

## 🔮 Future Enhancements (Version 2.0)

* Service Version Detection
* Real CVE API Integration
* Historical Scan Tracking
* Asset Inventory Management
* Executive Security Dashboard
* PDF Report Export
* Multi-Host Scanning
* User Authentication

---

## 👨‍💻 Author

Gangadhar

Cybersecurity | SOC Analyst | Security Engineer Aspirant

GitHub: https://github.com/ganga216
