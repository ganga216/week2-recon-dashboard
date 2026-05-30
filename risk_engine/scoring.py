import json

# Risk rules for common ports
RISK_RULES = {
    21: {
        "severity": "HIGH",
        "score": 30,
        "recommendation": "FTP detected. Consider using SFTP instead."
    },

    22: {
        "severity": "MEDIUM",
        "score": 15,
        "recommendation": "Use SSH keys and strong passwords."
    },

    23: {
        "severity": "CRITICAL",
        "score": 50,
        "recommendation": "Disable Telnet immediately and migrate to SSH."
    },

    25: {
        "severity": "MEDIUM",
        "score": 10,
        "recommendation": "Ensure SMTP server is properly secured."
    },

    53: {
        "severity": "LOW",
        "score": 5,
        "recommendation": "DNS service detected."
    },

    80: {
        "severity": "LOW",
        "score": 5,
        "recommendation": "HTTP detected. Consider enforcing HTTPS."
    },

    443: {
        "severity": "LOW",
        "score": 3,
        "recommendation": "HTTPS detected."
    },

    445: {
        "severity": "HIGH",
        "score": 35,
        "recommendation": "Review SMB exposure and patch vulnerabilities."
    },

    3389: {
        "severity": "HIGH",
        "score": 40,
        "recommendation": "Restrict RDP access and enable MFA."
    }
}


def analyze_port(port):
    """
    Analyze a single port and return risk information.
    """

    if port in RISK_RULES:
        return RISK_RULES[port]

    return {
        "severity": "INFO",
        "score": 1,
        "recommendation": "No specific recommendation available."
    }


def load_scan_results():
    """
    Load scan results from JSON file.
    """

    with open("data/scan_results.json", "r") as file:
        return json.load(file)


def overall_severity(score):
    """
    Determine overall severity based on total score.
    """

    if score >= 80:
        return "CRITICAL"

    elif score >= 50:
        return "HIGH"

    elif score >= 20:
        return "MEDIUM"

    return "LOW"


def analyze_scan():
    """
    Analyze all scan results.
    """

    results = load_scan_results()

    total_score = 0

    print("\n" + "=" * 60)
    print("NETWORK RISK ANALYSIS REPORT")
    print("=" * 60)

    for item in results:

        port = item["port"]

        analysis = analyze_port(port)

        total_score += analysis["score"]

        print(f"""
Port: {port}
Service: {item['service']}
State: {item['state']}
Severity: {analysis['severity']}
Risk Score: {analysis['score']}
Recommendation: {analysis['recommendation']}
""")

    print("=" * 60)
    print(f"Total Risk Score: {total_score}")
    print(f"Overall Severity: {overall_severity(total_score)}")
    print("=" * 60)


if __name__ == "__main__":
    analyze_scan()