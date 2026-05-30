import streamlit as st
import pandas as pd
import plotly.express as px
import json

# ---------------------------------
# Page Config
# ---------------------------------
st.set_page_config(
    page_title="Intelligent Network Recon Dashboard",
    layout="wide"
)

st.title("🔍 Intelligent Network Recon Dashboard")

st.markdown(
    "Automated Network Reconnaissance, Risk Analysis, Vulnerability Intelligence and Reporting"
)

# ---------------------------------
# Load Scan Results
# ---------------------------------
def load_scan_results():

    with open("data/scan_results.json", "r") as file:
        return json.load(file)


# ---------------------------------
# Load Report
# ---------------------------------
def load_report():

    try:
        with open("reports/report.json", "r") as file:
            return json.load(file)

    except FileNotFoundError:
        return None


# ---------------------------------
# Severity Classification
# ---------------------------------
def classify_port(port):

    if port == 23:
        return "CRITICAL"

    elif port in [21, 445, 3389]:
        return "HIGH"

    elif port in [22, 25]:
        return "MEDIUM"

    elif port in [80, 443]:
        return "LOW"

    return "INFO"


# ---------------------------------
# Attack Surface Analysis
# ---------------------------------
EXPOSURE_RULES = {
    21: 15,
    22: 10,
    23: 25,
    25: 10,
    80: 5,
    443: 3,
    445: 30,
    3389: 35
}


def calculate_attack_surface(df):

    score = 0

    for port in df["port"]:
        score += EXPOSURE_RULES.get(port, 1)

    return score


def attack_surface_rating(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 50:
        return "HIGH"

    elif score >= 20:
        return "MEDIUM"

    return "LOW"


# ---------------------------------
# Load Data
# ---------------------------------
scan_results = load_scan_results()

df = pd.DataFrame(scan_results)

df["severity"] = df["port"].apply(classify_port)

attack_surface_score = calculate_attack_surface(df)

exposure_level = attack_surface_rating(
    attack_surface_score
)

# ---------------------------------
# Dashboard Metrics
# ---------------------------------
total_findings = len(df)

open_ports = len(
    df[df["state"] == "open"]
)

critical_count = len(
    df[df["severity"] == "CRITICAL"]
)

high_count = len(
    df[df["severity"] == "HIGH"]
)

if critical_count > 0:
    overall_severity = "CRITICAL"

elif high_count > 0:
    overall_severity = "HIGH"

else:
    overall_severity = "MEDIUM"

# ---------------------------------
# Metric Cards
# ---------------------------------
col1, col2, col3, col4, col5 = st.columns(5)

col1.metric(
    "Total Findings",
    total_findings
)

col2.metric(
    "Open Ports",
    open_ports
)

col3.metric(
    "Overall Severity",
    overall_severity
)

col4.metric(
    "Attack Surface",
    attack_surface_score
)

col5.metric(
    "Exposure Level",
    exposure_level
)

# ---------------------------------
# Scan Results Table
# ---------------------------------
st.subheader("📋 Scan Results")

st.dataframe(
    df,
    use_container_width=True
)

# ---------------------------------
# Risk Distribution Chart
# ---------------------------------
st.subheader("📊 Risk Distribution")

severity_counts = (
    df["severity"]
    .value_counts()
    .reset_index()
)

severity_counts.columns = [
    "Severity",
    "Count"
]

fig1 = px.pie(
    severity_counts,
    names="Severity",
    values="Count",
    title="Severity Distribution"
)

st.plotly_chart(
    fig1,
    use_container_width=True
)

# ---------------------------------
# Service Distribution Chart
# ---------------------------------
st.subheader("🖥️ Services Detected")

service_counts = (
    df["service"]
    .value_counts()
    .reset_index()
)

service_counts.columns = [
    "Service",
    "Count"
]

fig2 = px.bar(
    service_counts,
    x="Service",
    y="Count",
    title="Detected Services"
)

st.plotly_chart(
    fig2,
    use_container_width=True
)

# ---------------------------------
# Open Ports
# ---------------------------------
st.subheader("🚪 Open Ports")

open_ports_df = df[
    df["state"] == "open"
]

st.dataframe(
    open_ports_df,
    use_container_width=True
)

# ---------------------------------
# Report Section
# ---------------------------------
report = load_report()

if report:

    st.divider()

    st.header("📄 Risk Assessment Report")

    total_cves = 0

    for finding in report["findings"]:
        total_cves += len(
            finding.get("cves", [])
        )

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Risk Score",
        report["total_risk_score"]
    )

    col2.metric(
        "Overall Severity",
        report["overall_severity"]
    )

    col3.metric(
        "Known Vulnerabilities",
        total_cves
    )

    findings_df = pd.DataFrame(
        report["findings"]
    )

    if "cves" in findings_df.columns:

        findings_df["cves"] = findings_df["cves"].apply(
            lambda x:
            ", ".join(x)
            if isinstance(x, list)
            else x
        )

    st.subheader("📋 Report Findings")

    st.dataframe(
        findings_df,
        use_container_width=True
    )

    st.subheader(
        "🛡 Security Recommendations"
    )

    recommendations = set()

    for finding in report["findings"]:

        recommendations.add(
            finding["recommendation"]
        )

    for rec in recommendations:

        st.success(rec)

    st.divider()

    st.header(
        "🎯 Attack Surface Analysis"
    )

    st.info(
        f"Attack Surface Score: "
        f"{attack_surface_score}"
    )

    st.warning(
        f"Exposure Level: "
        f"{exposure_level}"
    )

    with open(
        "reports/report.json",
        "r"
    ) as file:

        st.download_button(
            label="📥 Download JSON Report",
            data=file,
            file_name="report.json",
            mime="application/json"
        )

else:

    st.warning(
        "No report found. Run generate_report.py first."
    )