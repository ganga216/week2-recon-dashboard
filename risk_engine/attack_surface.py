import json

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


def load_scan_results():

    with open("data/scan_results.json", "r") as file:
        return json.load(file)


def calculate_attack_surface():

    results = load_scan_results()

    score = 0

    for item in results:

        score += EXPOSURE_RULES.get(
            item["port"],
            1
        )

    return score


def attack_surface_rating(score):

    if score >= 80:
        return "CRITICAL"

    elif score >= 50:
        return "HIGH"

    elif score >= 20:
        return "MEDIUM"

    return "LOW"


def generate_recommendations(results):

    recommendations = []

    for item in results:

        port = item["port"]

        if port == 22:
            recommendations.append(
                "Restrict SSH access."
            )

        elif port == 80:
            recommendations.append(
                "Use HTTPS."
            )

        elif port == 23:
            recommendations.append(
                "Disable Telnet."
            )

        elif port == 445:
            recommendations.append(
                "Review SMB exposure."
            )

    return list(set(recommendations))


def analyze_attack_surface():

    results = load_scan_results()

    score = calculate_attack_surface()

    rating = attack_surface_rating(score)

    recommendations = generate_recommendations(
        results
    )

    print("\n===== ATTACK SURFACE REPORT =====")

    print(
        f"\nAttack Surface Score: {score}"
    )

    print(
        f"Exposure Level: {rating}"
    )

    print("\nRecommendations:")

    for rec in recommendations:
        print(f"- {rec}")


if __name__ == "__main__":
    analyze_attack_surface()