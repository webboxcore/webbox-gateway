# webbox-gateway

`webbox-gateway` is an in-development Linux gateway for routing user traffic through a WireGuard VPN. The planned tunnel implementation uses [BoringTun](https://github.com/cloudflare/boringtun), Cloudflare's userspace WireGuard implementation.

The product goal is to let a user reach an individually addressed gateway at:

```text
https://{GUID}.gateway.domain.com
```

The hostname identifies a gateway and can be used by its management or provisioning service. WireGuard tunnel packets use UDP; an HTTPS URL alone does not carry a standard WireGuard tunnel. A WireGuard client can use the same hostname as its endpoint with a UDP port, while HTTPS serves the gateway's web/API interface. The exact port and management behavior are still to be defined.

> **Project status:** This repository is currently a Rust binary skeleton. It does not yet implement WireGuard, HTTP, gateway provisioning, packet forwarding, or a Debian service. The sections below describe the intended design and deployment direction, not working features.

## Intended architecture

The gateway is intended to run on Debian 13 Server and consist of these parts:

- **WireGuard data plane:** BoringTun processes WireGuard handshakes and encrypted UDP packets.
- **Virtual network interface:** A Linux TUN device carries decrypted IP packets between the tunnel and the host network.
- **Routing and forwarding:** Linux routing and firewall rules forward permitted traffic. Peer `AllowedIPs` must be enforced for traffic entering and leaving the tunnel.
- **Gateway identity and management:** A GUID maps a hostname to a gateway configuration and its authorized peers. HTTPS provides the management or provisioning interface; its scope is not implemented yet.
- **Operations:** A service manager, structured logs, and operational metrics support deployment and troubleshooting without exposing private key material.

## Protocol and network model

WireGuard normally transports encrypted packets over UDP. DNS may resolve `{GUID}.gateway.domain.com` to the gateway server, and a client configuration can use that name as its WireGuard endpoint, for example `gateway.domain.com:51820`. HTTPS on TCP is a separate service, usually on port 443, for the web/API interface.

If tunnel traffic must pass through an HTTPS-only connection, standard WireGuard over UDP does not provide that transport. That requirement would need a separately designed transport layer and compatible clients; it is not part of the current plan.

The gateway will need appropriate Linux privileges and network setup to create/configure a TUN interface and enable forwarding. Firewall policy, address allocation, DNS behavior, and whether each GUID runs as an isolated process or as a tenant in a shared service remain design decisions.

## Development

Requirements:

- Rust toolchain compatible with the edition declared in `Cargo.toml` (currently Rust 2024 edition)
- Cargo

Build and run the current skeleton:

```sh
cargo build
cargo run
```

At present, running the program prints `Hello, world!`.

## Planned configuration

The runtime configuration format has not been implemented or finalized. The initial design is expected to cover:

- Gateway GUID and public hostname
- WireGuard UDP listen address and port
- Tunnel interface name, address range, and MTU
- Gateway private key and peer public keys
- Per-peer allowed IPs and assigned tunnel addresses
- Forwarding and route policy
- HTTPS/API listener settings, if the management service is hosted by this project

Secrets should be supplied through protected files or a secret-management mechanism, not committed to the repository or written to logs. Configuration validation should reject invalid keys, conflicting routes, and unsafe or inconsistent network settings before the service starts.

## Debian 13 deployment direction

Deployment documentation will be completed as the implementation takes shape. A production installation is expected to require:

1. A Debian 13 host with a reachable public address and DNS for the gateway hostname(s).
2. Firewall rules allowing the chosen HTTPS TCP port and WireGuard UDP port.
3. Linux IP forwarding and routing/firewall configuration appropriate to the selected traffic policy.
4. A TLS certificate covering the HTTPS hostname scheme, likely through a wildcard certificate or automated per-hostname issuance.
5. Protected configuration and key storage, plus a system service for startup, restart, and shutdown handling.

Exact commands, service files, port defaults, and certificate procedures will be documented once those choices are implemented and verified.

## Security considerations

- Treat WireGuard private keys and provisioning credentials as secrets.
- Authorize each GUID and peer before returning configuration or allowing management actions.
- Enforce peer address restrictions and gateway route policy; do not assume a peer-supplied address is trustworthy.
- Avoid logging private keys, full client configurations, or other secret material.
- Apply resource limits and validate packet and configuration input at system boundaries.

## Roadmap

1. Specify gateway identity, provisioning, peer lifecycle, address allocation, and routing behavior.
2. Implement a single-gateway BoringTun UDP endpoint and TUN packet path.
3. Add validated configuration, peer management, and Linux forwarding setup.
4. Add HTTPS management/provisioning and GUID-to-gateway routing.
5. Package for Debian 13 with service configuration, operational visibility, and deployment instructions.

## License

This project is dual-licensed under your choice of either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE).
