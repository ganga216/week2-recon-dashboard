import json
import csv
import sys
import os

sys.path.append(
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    )
)

from utils.vulnerability_db import get_vulnerability

# -----------------------------
# Risk Rules
# -----------------------------
RISK_RULES = {
    21: {
        "severity": "HIGH",
        "score": 30,
        "recommendation": "Consider replacing FTP with SFTP."
    },

    22: {
        "severity": "MEDIUM",
        "score": 15,
        "recommendation": "Use SSH keys and strong passwords."
    },

    23: {
        "severity": "CRITICAL",
        "score": 50,
        "recommendation": "Disable Telnet immediately."
    },

    25: {
        "severity": "MEDIUM",
        "score": 10,
        "recommendation": "Secure SMTP configuration."
    },

    53: {
        "severity": "LOW",
        "score": 5,
        "recommendation": "DNS service detected."
    },

    80: {
        "severity": "LOW",
        "score": 5,
        "recommendation": "Consider enforcing HTTPS."
    },

    443: {
        "severity": "LOW",
        "score": 3,
        "recommendation": "HTTPS detected."
    },

    445: {
        "severity": "HIGH",
        "score": 35,
        "recommendation": "Review SMB exposure."
    },

    3389: {
        "severity": "HIGH",
        "score": 40,
        "recommendation": "Restrict RDP access."
    }
}


# -----------------------------
# Load Scan Results
# -----------------------------
def load_scan_results():

    with open("data/scan_results.json", "r") as file:
        return json.load(file)


# -----------------------------
# Analyze Port
# -----------------------------
def analyze_port(port):

    if port in RISK_RULES:
        return RISK_RULES[port]

    return {
        "severity": "INFO",
        "score": 1,
        "recommendation": "No specific recommendation available."
    }


# -----------------------------
# Overall Severity
# -----------------------------
def overall_severity(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 50:
        return "HIGH"

    elif score >= 20:
        return "MEDIUM"

    return "LOW"


# -----------------------------
# TXT Report
# -----------------------------
def generate_txt_report(results):

    total_score = 0

    with open("reports/report.txt", "w") as report:

        report.write("NETWORK RISK ASSESSMENT REPORT\n")
        report.write("=" * 50)
        report.write("\n\n")

        report.write("EXECUTIVE SUMMARY\n")
        report.write(
            "Automated reconnaissance findings and risk assessment.\n\n"
        )

        for item in results:

            analysis = analyze_port(item["port"])
            vuln = get_vulnerability(item["service"])

            total_score += analysis["score"]

            report.write(
                f"""
Port: {item['port']}
Service: {item['service']}
State: {item['state']}
Severity: {analysis['severity']}
Risk Score: {analysis['score']}
Recommendation: {analysis['recommendation']}
CVEs: {', '.join(vuln['cves']) if vuln['cves'] else 'None'}
Description: {vuln['description']}
--------------------------------------------------
"""
            )

        report.write("\n")
        report.write("=" * 50)
        report.write("\n")

        report.write(
            f"Total Risk Score: {total_score}\n"
        )

        report.write(
            f"Overall Severity: "
            f"{overall_severity(total_score)}\n"
        )

    print("TXT report generated.")


# -----------------------------
# CSV Report
# -----------------------------
def generate_csv_report(results):

    with open(
        "reports/report.csv",
        "w",
        newline=""
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            "Port",
            "Service",
            "State",
            "Severity",
            "Risk Score",
            "Recommendation",
            "CVEs",
            "Description"
        ])

        for item in results:

            analysis = analyze_port(item["port"])
            vuln = get_vulnerability(item["service"])

            writer.writerow([
                item["port"],
                item["service"],
                item["state"],
                analysis["severity"],
                analysis["score"],
                analysis["recommendation"],
                ", ".join(vuln["cves"]),
                vuln["description"]
            ])

    print("CSV report generated.")


# -----------------------------
# JSON Report
# -----------------------------
def generate_json_report(results):

    report_data = []

    total_score = 0

    for item in results:

        analysis = analyze_port(item["port"])
        vuln = get_vulnerability(item["service"])

        total_score += analysis["score"]

        report_data.append({

            "port": item["port"],
            "service": item["service"],
            "state": item["state"],

            "severity":
                analysis["severity"],

            "risk_score":
                analysis["score"],

            "recommendation":
                analysis["recommendation"],

            "cves":
                vuln["cves"],

            "description":
                vuln["description"]
        })

    final_report = {

        "overall_severity":
            overall_severity(total_score),

        "total_risk_score":
            total_score,

        "findings":
            report_data
    }

    with open(
        "reports/report.json",
        "w"
    ) as file:

        json.dump(
            final_report,
            file,
            indent=4
        )

    print("JSON report generated.")


# -----------------------------
# Main
# -----------------------------
def main():

    results = load_scan_results()

    generate_txt_report(results)

    generate_csv_report(results)

    generate_json_report(results)

    print("\nAll reports generated successfully.")


if __name__ == "__main__":
    main()