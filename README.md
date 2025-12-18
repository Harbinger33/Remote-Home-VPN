Custom VPN: Encrypted TUN/TAP Tunnel (Client–Server)

A custom Virtual Private Network (VPN) implementation that creates an encrypted tunnel between a remote client and an internal private network. The primary goal is to securely access private subnets, hosts, and services from remote locations without exposing internal resources directly to the public internet.

# Overview

This project implements a user-space VPN using TUN/TAP interfaces to capture and forward IP packets through an authenticated and encrypted tunnel. The VPN enables seamless routing into a private internal network while preserving confidentiality, integrity, and controlled access.

The implementation focuses on understanding packet-level networking, routing, and modern cryptographic protection rather than relying on existing VPN frameworks.

# Features

* Secure remote access to internal private networks
* User-space packet tunneling using TUN/TAP interfaces
* Authenticated encryption using AES-GCM
* Client–server VPN architecture
* IP routing and packet forwarding across tunnel interfaces
* Logging and debugging support for packet flow and tunnel state
* Designed for Linux-based systems
# Architecture

High-level design:

1. The client establishes a connection to the VPN server over an untrusted network.
2. A secure handshake is performed to establish session parameters and encryption keys.
3. A TUN interface is created on both the client and server.
4. Client traffic destined for private subnets is routed into the TUN interface.
5. Packets are encrypted and encapsulated before being sent to the server.
6. The server decrypts packets and forwards them to the internal network.
7. Return traffic follows the reverse path through the encrypted tunnel.


# Threat Model

The VPN is designed to protect against:

* Eavesdropping on untrusted networks
* Packet tampering and injection
* Accidental exposure of internal services to the public internet

The following are not guaranteed unless explicitly implemented:

* Certificate-based authentication
* Perfect forward secrecy
* Protection against a compromised endpoint

# Project Structure

Repository layout example:

```
.
├── client/
│   ├── vpn_tls_auth_tun.py
│   └── client1_auth.json
├── server/
│   ├── vpn_tls_auth_tun.py
│   └── gw_vm_auth.json
|   └── server.crt
|   └── server.key
|   └── users.json
|   └── duckdns/
|       ├── duck.sh
|       └── duck.log
└── README.md
└── requirements.txt
```

# Requirements

* Linux operating system
* Python 3.10 or newer
* Root privileges to create TUN interfaces and modify routing tables
* Python dependencies listed in requirements.txt

Install dependencies:

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt

# Configuration

Create configuration files for both client and server.

Example client configuration:

```
{
  "server_host": "vpn.example.com",
  "server_port": 4444,
  "tun_name": "tun0",
  "client_tun_ip": "10.8.0.2/24",
  "server_tun_ip": "10.8.0.1",
  "routes": ["192.168.1.0/24"],
  "log_level": "INFO"
}
```

Example server configuration:

```
{
  "listen_host": "0.0.0.0",
  "listen_port": 4444,
  "tun_name": "tun0",
  "server_tun_ip": "10.8.0.1/24",
  "internal_iface": "eth0",
  "enable_ip_forward": true,
  "log_level": "INFO"
}
```

# Running the VPN

**Server Setup**

Enable IP forwarding:

    sudo sysctl -w net.ipv4.ip_forward=1

Run the server (switch to the server directory):

    sudo python3 vpn_tls_auth_tun.py server config.json

**Client Setup**

Run the client (switch to the client directory):

    sudo python3 vpn_tls_auth_tun.py client config.json

# Routing and NAT

To access internal subnets behind the VPN server, traffic must be forwarded correctly.

NAT (Masquerade) Example

```
sudo iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE
sudo iptables -A FORWARD -i tun0 -o eth0 -j ACCEPT
sudo iptables -A FORWARD -i eth0 -o tun0 -m state --state ESTABLISHED,RELATED -j ACCEPT
```

Alternatively, a static route can be added on the router to forward tunnel traffic to the VPN server.

# Verification and Testing

After connecting:

Check tunnel interface:

    ip addr show tun0

Check routing table:

    ip route

Test internal connectivity:

```
ping 192.168.1.10
ssh user@192.168.1.10
```

Capture traffic if needed:

    sudo tcpdump -i tun0 -n

# Troubleshooting

* Ensure the TUN interface exists and is up
* Verify routing tables on both client and server
* Confirm IP forwarding is enabled on the server
* Check firewall and iptables rules
* Validate encryption keys and handshake logs

# Future Work

* Mutual authentication using certificates
* Perfect forward secrecy via ephemeral key exchange
* Multi-client support
* Replay protection
* Cross-platform support
* Improved logging and observability
* Restructure and code everything in C with QUIC UDP for faster connections
* Simplify the process for an enduser to connect to the VPN
