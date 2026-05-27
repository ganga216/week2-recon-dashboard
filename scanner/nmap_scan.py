import nmap
import json


def run_scan():
    scanner = nmap.PortScanner()

    target = input("Enter target IP or domain: ")

    print(f"\nScanning {target}...\n")

    results = []

    try:
        scanner.scan(target, arguments="-sV")

        for host in scanner.all_hosts():

            print("=" * 60)
            print(f"Host: {host}")
            print("=" * 60)

            open_ports = 0

            for proto in scanner[host].all_protocols():

                print(f"\nProtocol: {proto}")

                ports = sorted(scanner[host][proto].keys())

                for port in ports:

                    service = scanner[host][proto][port]

                    state = service.get("state", "unknown")
                    service_name = service.get("name", "unknown")
                    product = service.get("product", "Unknown")

                    print(
                        f"Port: {port} | "
                        f"State: {state} | "
                        f"Service: {service_name} | "
                        f"Version: {product}"
                    )

                    if state == "open":
                        open_ports += 1

                    results.append({
                        "host": host,
                        "protocol": proto,
                        "port": port,
                        "state": state,
                        "service": service_name,
                        "version": product
                    })

            print(f"\nTotal Open Ports: {open_ports}")

        # Save scan results
        with open("data/scan_results.json", "w") as file:
            json.dump(results, file, indent=4)

        print("\nScan results saved to data/scan_results.json")

    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    run_scan()