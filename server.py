import socket
import ssl
import threading
import time
from fingerprint import fingerprint_target

HOST = "0.0.0.0"
PORT = 9000

total_requests = 0
start_time = time.time()
lock = threading.Lock()

def handle_client(conn, addr):
    global total_requests

    try:
        data = conn.recv(4096).decode()
        targets = data.strip().splitlines()

        print(f"\nClient connected: {addr}")

        for target in targets:
            host, ports = target.split("|")
            ports = ports.split(",")

            conn.send(f"\nTarget: {host}\n".encode())

            for port in ports:
                print(f"Scanning {host}:{port}")

                start = time.time()
                server, version = fingerprint_target(host, int(port))
                end = time.time()

                rt = end - start

                with lock:
                    total_requests += 1
                    throughput = total_requests / (time.time() - start_time)

                msg = (
                    f"  {port:<5} → {server} {version} "
                    f"({rt:.3f}s) | TH={throughput:.2f}\n"
                )

                conn.send(msg.encode())

        conn.send(b"\nScan completed\n")

    except Exception as e:
        conn.send(f"Error: {e}".encode())

    finally:
        conn.close()

def start_server():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("server.crt", "server.key")

    sock = socket.socket()
    sock.bind((HOST, PORT))
    sock.listen(10)

    print("\nSecure Fingerprint Server Started\n")

    while True:
        client, addr = sock.accept()
        conn = context.wrap_socket(client, server_side=True)

        threading.Thread(
            target=handle_client,
            args=(conn, addr),
            daemon=True
        ).start()

if __name__ == "__main__":
    start_server()