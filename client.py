import socket
import ssl
import time

SERVER = "127.0.0.1"
PORT = 9000

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"
BOLD = "\033[1m"


def banner():
    print(CYAN + BOLD)
    print("===================================================")
    print("        Secure Web Server Fingerprinting Tool")
    print("===================================================")
    print(RESET)


def header():
    print(GREEN)
    print("----------------------------------------------------------------")
    print(f"{'HOST':15} {'PORT':6} {'STATUS':12} {'SERVER':15} {'TIME'}")
    print("----------------------------------------------------------------")
    print(RESET)


def run():
    banner()

    targets = []

    print("Enter hosts (blank to finish)")
    while True:
        h = input("> ").strip()
        if not h:
            break
        targets.append(h)

    ports = ["80", "443", "8080"]

    payload = ""
    for t in targets:
        payload += f"{t}|{','.join(ports)}\n"

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    print(YELLOW + "\nScanning targets...\n" + RESET)
    header()

    start = time.time()
    total = 0
    current_host = ""

    with socket.create_connection((SERVER, PORT)) as s:
        with ctx.wrap_socket(s, server_hostname=SERVER) as conn:
            conn.send(payload.encode())

            buffer = ""

            while True:
                data = conn.recv(1024)
                if not data:
                    break

                buffer += data.decode()

                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)

                    # detect host line
                    if line.startswith("Target:"):
                        current_host = line.split(":")[1].strip()
                        continue

                    if "→" in line:
                        left, right = line.split("→")

                        port = left.strip()

                        server = right.split("(")[0].strip()
                        time_taken = right.split("(")[1].replace(")", "")

                        status = "open"
                        if "closed" in server:
                            status = "closed"
                        elif "filtered" in server:
                            status = "filtered"
                        elif "invalid" in server:
                            status = "invalid"

                        print(
                            f"{current_host:15} "
                            f"{port:6} "
                            f"{status:12} "
                            f"{server:15} "
                            f"{time_taken}"
                        )

                        total += 1

    end = time.time()
    latency = end - start
    throughput = total / latency if latency else 0

    print("\n----------------------------------------------------------------")
    print(CYAN + BOLD + "\nPerformance Metrics\n" + RESET)

    print(f"Total Scans   : {total}")
    print(f"Client Latency: {latency:.3f} sec")
    print(f"Throughput    : {throughput:.2f} req/sec")

    print("\n----------------------------------------------------------------")
    print(GREEN + "Scan Completed Successfully\n" + RESET)


if __name__ == "__main__":
    run()