#!/usr/bin/env python3
import os
import sys
import json
import socket
import ssl
import select
import struct
import fcntl
import bcrypt
import pyotp
from typing import Optional, Dict, Any, List

# -------- TUN constants --------
TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_NO_PI = 0x1000

USER_DB = "users.json"   # local JSON user database


# -------- Utility: config & user DB --------

def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r") as f:
        return json.load(f)


def load_users() -> Dict[str, Any]:
    if not os.path.exists(USER_DB):
        return {}
    with open(USER_DB, "r") as f:
        return json.load(f)


def save_users(db: Dict[str, Any]) -> None:
    with open(USER_DB, "w") as f:
        json.dump(db, f, indent=2)


def add_user(username: str, password: str, enable_2fa: bool = False) -> None:
    db = load_users()
    if username in db:
        print(f"[ADDUSER] User {username} already exists")
        return

    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    entry: Dict[str, Any] = {"pw": pw_hash.decode("utf-8"), "2fa": False}

    if enable_2fa:
        secret = pyotp.random_base32()
        entry["2fa"] = True
        entry["totp"] = secret
        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(username, issuer_name="MyCustomVPN")
        print("[ADDUSER] TOTP secret created")
        print("[ADDUSER] Scan this URI in an Authenticator app:")
        print(uri)

    db[username] = entry
    save_users(db)
    print(f"[ADDUSER] User {username} added successfully")


def verify_login(username: str, password: str, otp: Optional[str]) -> bool:
    db = load_users()
    if username not in db:
        print(f"[AUTH] Unknown user: {username}")
        return False

    record = db[username]
    pw_hash = record["pw"].encode("utf-8")

    if not bcrypt.checkpw(password.encode("utf-8"), pw_hash):
        print(f"[AUTH] Bad password for user {username}")
        return False

    if record.get("2fa"):
        if otp is None:
            print(f"[AUTH] OTP required for user {username}, but not provided")
            return False
        totp = pyotp.TOTP(record["totp"])
        if not totp.verify(otp, valid_window=1):
            print(f"[AUTH] Bad OTP for user {username}")
            return False

    print(f"[AUTH] Authentication success for user {username}")
    return True


# -------- TUN utility --------

def open_tun(name: str) -> int:
    tun = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(tun, TUNSETIFF, ifr)
    return tun


def configure_tun(name: str, cidr: str) -> None:
    os.system(f"ip addr add {cidr} dev {name} 2>/dev/null || true")
    os.system(f"ip link set dev {name} up")


def ip_in_vpn_subnet(pkt: bytes, vpn_prefix: str) -> bool:
    """
    Very simple IPv4 check: examine destination IP in packet and see if it starts with vpn_prefix.
    vpn_prefix like '10.100.0.' (note trailing dot).
    """
    if len(pkt) < 20:
        return False
    version = pkt[0] >> 4
    if version != 4:
        return False
    # IPv4 dest is bytes 16..19
    d0, d1, d2, d3 = pkt[16], pkt[17], pkt[18], pkt[19]
    dst_ip = f"{d0}.{d1}.{d2}.{d3}"
    return dst_ip.startswith(vpn_prefix)


# -------- JSON over TLS helpers (hardened) --------

def recv_json_line(sock: ssl.SSLSocket) -> Dict[str, Any]:
    """
    Receive a single line of JSON terminated by '\n'.
    Hardened against malformed / oversized input.
    """
    buf = b""
    while b"\n" not in buf:
        try:
            chunk = sock.recv(1024)
        except Exception:
            raise ConnectionError("socket error during JSON read")

        if not chunk:
            raise ConnectionError("connection closed before JSON complete")

        # Limit input size to avoid JSON bombs
        if len(buf) + len(chunk) > 4096:
            raise ValueError("JSON payload too large")

        buf += chunk

    line, _, _ = buf.partition(b"\n")

    try:
        return json.loads(line.decode("utf-8"))
    except Exception:
        raise ValueError("invalid JSON payload")


def send_json_line(sock: ssl.SSLSocket, obj: Dict[str, Any]) -> None:
    data = json.dumps(obj).encode("utf-8") + b"\n"
    sock.sendall(data)


# -------- Helper for safe client removal --------

def safe_close_client(c: ssl.SSLSocket, clients: List[ssl.SSLSocket]) -> None:
    try:
        c.close()
    except Exception:
        pass
    if c in clients:
        clients.remove(c)


# -------- Server side: multi-client VPN with auth + hardening --------

def run_server(cfg: Dict[str, Any]) -> None:
    tun_name = cfg["tun"]["name"]
    tun_ip = cfg["tun"]["ip"]
    tun_cidr = cfg["tun"]["cidr"]  # e.g., 24 for multi-client
    bind_ip = cfg["listen"]["bind_ip"]
    bind_port = int(cfg["listen"]["bind_port"])
    certfile = cfg["cert"]["certfile"]
    keyfile = cfg["cert"]["keyfile"]
    vpn_prefix = cfg.get("vpn_prefix", "10.100.0.")

    print(f"[SERVER] Opening TUN {tun_name}")
    tun_fd = open_tun(tun_name)
    configure_tun(tun_name, f"{tun_ip}/{tun_cidr}")

    print(f"[SERVER] Binding TCP {bind_ip}:{bind_port}")
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind((bind_ip, bind_port))
    srv_sock.listen(20)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)

    print("[SERVER] Ready – waiting for VPN clients...")

    clients: List[ssl.SSLSocket] = []

    try:
        while True:
            read_list = [srv_sock, tun_fd] + clients
            rlist, _, _ = select.select(read_list, [], [])

            # New incoming TCP connection
            if srv_sock in rlist:
                try:
                    conn, addr = srv_sock.accept()
                    print(f"[SERVER] Incoming TCP connection from {addr}")
                except OSError as e:
                    print(f"[SERVER] accept() error: {e}")
                    continue

                # Upgrade to TLS
                try:
                    tls = ctx.wrap_socket(conn, server_side=True)
                    print(f"[SERVER] TLS established with {addr}")
                except Exception as e:
                    print(f"[SERVER] TLS handshake failed from {addr}: {e}")
                    conn.close()
                    continue

                # Authentication handshake (hardened)
                try:
                    creds = recv_json_line(tls)
                    username = creds.get("user")
                    password = creds.get("pw")
                    otp = creds.get("otp")

                    if not username or not password:
                        print("[SERVER] Missing username/password in auth")
                        send_json_line(tls, {"status": "error", "reason": "missing credentials"})
                        tls.close()
                        continue

                    if not verify_login(username, password, otp):
                        send_json_line(tls, {"status": "error", "reason": "auth failed"})
                        tls.close()
                        continue

                    send_json_line(tls, {"status": "ok"})
                    print(f"[SERVER] {username} authenticated; adding to clients")
                    clients.append(tls)

                except (ConnectionError, ValueError) as e:
                    print("[SERVER] Error during authentication:", e)
                    tls.close()
                    continue
                except Exception as e:
                    print("[SERVER] Unexpected error during authentication:", e)
                    tls.close()
                    continue

            # Packet from kernel (LAN or VPN dest)
            if tun_fd in rlist:
                try:
                    packet = os.read(tun_fd, 65535)
                except OSError as e:
                    print("[SERVER] Error reading from TUN:", e)
                    packet = b""

                # Drop too-short / malformed packets
                if packet and len(packet) < 20:
                    print("[SERVER] Dropped malformed packet: too short")
                    packet = b""

                if packet and ip_in_vpn_subnet(packet, vpn_prefix=vpn_prefix):
                    dead: List[ssl.SSLSocket] = []
                    for c in clients:
                        try:
                            c.sendall(packet)
                        except Exception as e:
                            print("[SERVER] Error sending to client:", e)
                            dead.append(c)
                    for d in dead:
                        safe_close_client(d, clients)

            # Packets from clients -> TUN
            for c in list(clients):
                if c in rlist:
                    try:
                        data = c.recv(65535)
                    except Exception as e:
                        print("[SERVER] Error receiving from client:", e)
                        data = b""

                    if not data:
                        print("[SERVER] Client disconnected cleanly")
                        safe_close_client(c, clients)
                        continue

                    try:
                        os.write(tun_fd, data)
                    except OSError as e:
                        print("[SERVER] Error writing to TUN:", e)

    finally:
        print("[SERVER] Shutting down")
        for c in clients:
            try:
                c.close()
            except Exception:
                pass
        srv_sock.close()
        os.close(tun_fd)


# -------- Client side (MFA prompt + hardened) --------

def run_client(cfg: Dict[str, Any]) -> None:
    tun_name = cfg["tun"]["name"]
    tun_ip = cfg["tun"]["ip"]
    tun_cidr = cfg["tun"]["cidr"]
    server_ip = cfg["remote"]["server_ip"]
    server_port = int(cfg["remote"]["server_port"])

    auth = cfg.get("auth", {})
    username = auth.get("user")
    password = auth.get("password")
    otp = auth.get("otp")

    if not username or not password:
        print("[CLIENT] Missing username/password in config.auth")
        return

    # If config says to prompt for OTP, ask at runtime
    if auth.get("use_otp_prompt", False):
        try:
            otp = input(f"Enter current OTP for user {username}: ").strip()
        except KeyboardInterrupt:
            print("\n[CLIENT] OTP entry cancelled")
            return

    print(f"[CLIENT] Opening TUN {tun_name}")
    tun_fd = open_tun(tun_name)
    configure_tun(tun_name, f"{tun_ip}/{tun_cidr}")

    # post-up route (Client-side) be connected to internal home network
    route_cmd = cfg.get("post_up_route")
    if route_cmd:
        print(f"[CLIENT] Adding route: {route_cmd}")
        os.system(f"ip route add {route_cmd} dev {tun_name} 2>/dev/null || true")

    print(f"[CLIENT] Connecting to {server_ip}:{server_port}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # for class project; in production, verify CA!

    try:
        tls = ctx.wrap_socket(sock, server_hostname="vpn")
        tls.connect((server_ip, server_port))
        print("[CLIENT] TLS connection established")
    except Exception as e:
        print("[CLIENT] Failed to connect / TLS handshake:", e)
        sock.close()
        os.close(tun_fd)
        return

    # Send credentials
    creds = {"user": username, "pw": password, "otp": otp}
    try:
        send_json_line(tls, creds)
        resp = recv_json_line(tls)
    except Exception as e:
        print("[CLIENT] Error during auth handshake:", e)
        tls.close()
        os.close(tun_fd)
        return

    if resp.get("status") != "ok":
        print("[CLIENT] Authentication failed:", resp.get("reason"))
        tls.close()
        os.close(tun_fd)
        return

    print("[CLIENT] Authenticated, tunnel is up")

    try:
        while True:
            rlist, _, _ = select.select([tun_fd, tls], [], [])

            if tun_fd in rlist:
                try:
                    packet = os.read(tun_fd, 65535)
                except OSError as e:
                    print("[CLIENT] Error reading from TUN:", e)
                    break

                if packet:
                    try:
                        tls.sendall(packet)
                    except Exception as e:
                        print("[CLIENT] Error sending to server:", e)
                        break

            if tls in rlist:
                try:
                    data = tls.recv(65535)
                except Exception as e:
                    print("[CLIENT] Error receiving from server:", e)
                    break

                if not data:
                    print("[CLIENT] Server closed connection")
                    break

                try:
                    os.write(tun_fd, data)
                except OSError as e:
                    print("[CLIENT] Error writing to TUN:", e)
                    break

    finally:
        try:
            tls.close()
        except Exception:
            pass
        os.close(tun_fd)
        print("[CLIENT] Client shutting down")


# -------- Main entry --------

def main() -> None:
    if len(sys.argv) < 3:
        print("Usage:")
        print("  vpn_auth_multi.py server CONFIG.json")
        print("  vpn_auth_multi.py client CONFIG.json")
        print("  vpn_auth_multi.py adduser USERNAME PASSWORD [--2fa]")
        sys.exit(1)

    mode = sys.argv[1]

    if mode == "adduser":
        if len(sys.argv) < 4:
            print("Usage: vpn_auth_multi.py adduser USERNAME PASSWORD [--2fa]")
            sys.exit(1)
        username = sys.argv[2]
        password = sys.argv[3]
        enable_2fa = ("--2fa" in sys.argv[4:])
        add_user(username, password, enable_2fa)
        return

    cfg_path = sys.argv[2]
    cfg = load_config(cfg_path)

    if mode == "server":
        run_server(cfg)
    elif mode == "client":
        run_client(cfg)
    else:
        print("Mode must be one of: server, client, adduser")
        sys.exit(1)


if __name__ == "__main__":
    main()
