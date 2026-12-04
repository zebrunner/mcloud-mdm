"""An MQTT CONNECT over TLS to the MQTT proxy of tests/android_e2e.sh: prints the return code of the CONNACK.

python3 mqtt_login.py <port> <client ID> <user> <password>
"""

import socket
import ssl
import struct
import sys


def field(value: str) -> bytes:
    data = value.encode()
    return struct.pack(">H", len(data)) + data


def main() -> None:
    port, client, user, password = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
    body = field("MQTT") + bytes([4, 0xC2]) + struct.pack(">H", 60) + field(client) + field(user) + field(password)
    packet = bytes([0x10, len(body)]) + body
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", int(port)), timeout=20) as raw, context.wrap_socket(raw) as tls:
        tls.sendall(packet)
        ack = tls.recv(4)
    print(ack[3] if len(ack) == 4 else "none")


if __name__ == "__main__":
    main()
