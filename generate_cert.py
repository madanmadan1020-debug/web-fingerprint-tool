from OpenSSL import crypto
import os
import time

# Colors
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
RESET = "\033[0m"
BOLD = "\033[1m"


def banner():
    print(CYAN + BOLD)
    print("==============================================")
    print("        SSL Certificate Generator")
    print("     Secure Fingerprinting Tool Setup")
    print("==============================================")
    print(RESET)


def generate_cert():
    banner()

    print(YELLOW + "[1] Generating RSA private key..." + RESET)
    time.sleep(0.5)

    k = crypto.PKey()
    k.generate_key(crypto.TYPE_RSA, 2048)

    print(YELLOW + "[2] Creating self-signed certificate..." + RESET)
    time.sleep(0.5)

    cert = crypto.X509()
    cert.get_subject().C = "IN"
    cert.get_subject().ST = "Karnataka"
    cert.get_subject().L = "Bangalore"
    cert.get_subject().O = "PES University"
    cert.get_subject().OU = "CSE"
    cert.get_subject().CN = "localhost"

    cert.set_serial_number(1000)
    cert.gmtime_adj_notBefore(0)
    cert.gmtime_adj_notAfter(365 * 24 * 60 * 60)

    cert.set_issuer(cert.get_subject())
    cert.set_pubkey(k)

    print(YELLOW + "[3] Signing certificate..." + RESET)
    time.sleep(0.5)

    cert.sign(k, "sha256")

    print(YELLOW + "[4] Writing certificate files..." + RESET)
    time.sleep(0.5)

    with open("server.crt", "wb") as f:
        f.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))

    with open("server.key", "wb") as f:
        f.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, k))

    print(GREEN + "\n┌──────────────────────────────────────────┐")
    print("│        SSL SETUP COMPLETED SUCCESSFULLY  │")
    print("└──────────────────────────────────────────┘" + RESET)

    print(CYAN + "\nGenerated Files:" + RESET)
    print("   • server.crt  (Certificate)")
    print("   • server.key  (Private Key)")


if __name__ == "__main__":
    generate_cert()