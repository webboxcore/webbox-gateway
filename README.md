# webbox-gateway

`webbox-gateway` is a Linux WireGuard gateway written in Rust using [BoringTun](https://github.com/cloudflare/boringtun). The intended product lets a user connect to an individual gateway identified by a hostname such as `https://{GUID}.gateway.domain.com`.

WireGuard tunnel traffic uses UDP. The hostname can resolve to the gateway and be used as a WireGuard endpoint with a UDP port (by default, the example config uses `51820`). HTTPS is a separate management or provisioning interface and is not implemented by this service.

## Current status

The repository now contains a single-peer WireGuard server MVP:

- Processes WireGuard UDP packets with BoringTun.
- Creates a Linux TUN interface and forwards packets between it and one configured peer.
- Checks the peer's `allowed_ips` for packets in both directions.
- Learns and updates a roaming peer's UDP endpoint from authenticated traffic.
- Supports a TOML config, a `--check-config` validation mode, and Ctrl-C shutdown.
- Includes an example systemd unit for Debian 13.

Gateway provisioning, GUID/domain management, HTTPS, multiple peers, automatic firewall/NAT setup, and a management API are not implemented yet. The service does not configure Debian's IP forwarding or firewall rules for you.

## Requirements

- Linux with `/dev/net/tun` available; the deployment target is Debian 13 Server.
- Rust toolchain and Cargo to build from source.
- `CAP_NET_ADMIN` (typically root) to create/configure the TUN interface.
- A WireGuard client key pair and a configured peer public key.

## Build and run

```sh
cargo build --release
sudo install -D -m 0755 target/release/webbox-gateway /usr/local/bin/webbox-gateway
```

Copy `config.example.toml` to `/etc/webbox-gateway/config.toml`, edit it, and create the gateway private key file. The key file must contain a standard base64-encoded 32-byte WireGuard private key and be mode `0600`:

```sh
sudo install -d -m 0700 /etc/webbox-gateway
umask 077
wg genkey > /tmp/webbox-gateway-private.key
sudo install -m 0600 /tmp/webbox-gateway-private.key /etc/webbox-gateway/private.key
```

Set `private_key_file` and `peer.public_key` in the TOML file. Validate config and keys before starting:

```sh
sudo webbox-gateway --config /etc/webbox-gateway/config.toml --check-config
sudo webbox-gateway --config /etc/webbox-gateway/config.toml
```

The program refuses a private key file that is readable by group or other users. Avoid putting private keys directly in TOML, command arguments, or logs.

The peer's `allowed_ips` are the client tunnel addresses/routes the gateway associates with that peer. For the example network, configure the client with `Address = 10.66.0.2/32`, the server's public key, and `Endpoint = {GUID}.gateway.domain.com:51820`. Client-side `AllowedIPs` determine what traffic the client sends through the VPN.

## Debian 13 network setup

The service only creates the TUN interface and moves IP packets between it and the WireGuard peer. For a full-tunnel client that exits through the Debian host, an administrator must also:

1. Resolve the gateway hostname to the server's public IP and allow inbound UDP `51820` (or the configured UDP port) through any cloud and host firewalls.
2. Enable IPv4 forwarding, and IPv6 forwarding if IPv6 is routed.
3. Configure firewall forwarding from the TUN interface to the WAN interface and return traffic back to TUN.
4. Add source NAT/masquerading for client addresses if the upstream network does not route the tunnel subnet back through this server.

The service intentionally does not install or modify firewall/NAT rules. Configure and review those rules for your host's interface names and security policy. HTTPS on TCP `443` needs a separate HTTP service and TLS termination layer.

## systemd

`deploy/webbox-gateway.service` is an example unit. Before installing it, create a dedicated `webbox-gateway` system user and group, install the binary at `/usr/local/bin/webbox-gateway`, and ensure that account can read the configuration and private key. Then install and start the unit:

```sh
sudo install -m 0644 deploy/webbox-gateway.service /etc/systemd/system/webbox-gateway.service
sudo systemctl daemon-reload
sudo systemctl enable --now webbox-gateway
sudo systemctl status webbox-gateway
```

The unit grants only `CAP_NET_ADMIN`, which is needed to create/configure the TUN interface. Adjust paths if you install elsewhere.

## Configuration

See [`config.example.toml`](config.example.toml) for a complete example. Required fields:

| Field | Meaning |
| --- | --- |
| `listen` | UDP socket address for WireGuard packets |
| `interface` | Linux TUN interface name (up to 15 characters) |
| `address` | Gateway tunnel interface address in CIDR notation |
| `private_key_file` | Path to a mode-0600 base64 private key file |
| `peer.public_key` | Base64-encoded peer public key |
| `peer.allowed_ips` | One or more CIDRs assigned/routed through the peer |

Optional fields are `mtu` (default `1420`), `peer.endpoint` (initial endpoint for a fixed peer), and `peer.persistent_keepalive` (seconds). Without an endpoint, the service learns it from the first authenticated peer packet.

## Logging

The service writes structured logs to stderr. Set `RUST_LOG=debug` for packet-drop diagnostics. Packet contents and keys are not logged.

## License

This project is dual-licensed under your choice of either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE).
