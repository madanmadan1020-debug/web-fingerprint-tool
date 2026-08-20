import socket
import ssl

TIMEOUT = 1.5

fingerprint_db = {
    "nginx": "NGINX",
    "apache": "Apache",
    "cloudflare": "Cloudflare",
    "gws": "Google",
    "iis": "Microsoft IIS"
}

def fingerprint_target(host, port):
    try:
        sock = socket.create_connection((host, port), timeout=TIMEOUT)

        if port == 443:
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=host)

        response = send_request(sock, host)

        sock.close()

        return parse_response(response)

    except socket.timeout:
        return "filtered", ""

    except ConnectionRefusedError:
        return "closed", ""

    except ssl.SSLError:
        return "ssl-error", ""

    except socket.gaierror:
        return "invalid-host", ""

    except Exception:
        return "error", ""


def send_request(sock, host):
    request = (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Connection: close\r\n\r\n"
    )

    sock.send(request.encode())
    sock.settimeout(TIMEOUT)

    try:
        data = sock.recv(4096)
        return data.decode(errors="ignore")
    except:
        return ""


def parse_response(response):
    if not response:
        return "no-response", ""

    for line in response.splitlines():
        if line.lower().startswith("server:"):
            value = line.split(":", 1)[1].strip()
            name = value.split("/")[0].lower()

            return fingerprint_db.get(name, name), value

    return "unknown", ""