use std::{
    fs,
    io::{self, IsTerminal},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use anyhow::{Context, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519,
};
use clap::Parser;
use ipnet::IpNet;
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::{MissedTickBehavior, interval},
};
use tracing::{debug, info};
use tun::Configuration;

#[derive(Parser, Debug)]
#[command(
    version,
    about = "A single-peer WireGuard gateway powered by BoringTun"
)]
struct Args {
    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "/etc/webbox-gateway/config.toml")]
    config: PathBuf,

    /// Validate the configuration and exit without opening network devices.
    #[arg(long)]
    check_config: bool,
}

#[derive(Debug, Deserialize)]
struct Config {
    listen: SocketAddr,
    interface: String,
    address: IpNet,
    #[serde(default = "default_mtu")]
    mtu: u16,
    private_key_file: PathBuf,
    peer: PeerConfig,
}

#[derive(Debug, Deserialize)]
struct PeerConfig {
    public_key: String,
    #[serde(default)]
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpNet>,
    #[serde(default)]
    persistent_keepalive: Option<u16>,
}

const fn default_mtu() -> u16 {
    1420
}

struct Keys {
    private: x25519::StaticSecret,
    peer_public: x25519::PublicKey,
}

fn decode_key(value: &str, label: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(value.trim())
        .with_context(|| format!("{label} must be base64"))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow::anyhow!(
            "{label} must decode to exactly 32 bytes (got {})",
            bytes.len()
        )
    })
}

fn read_private_key(path: &Path) -> anyhow::Result<x25519::StaticSecret> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path)
            .with_context(|| format!("reading private key metadata from {}", path.display()))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!(
                "private key file {} must not be accessible by group or others (recommended mode: 0600)",
                path.display()
            );
        }
    }
    let value = fs::read_to_string(path)
        .with_context(|| format!("reading private key from {}", path.display()))?;
    Ok(x25519::StaticSecret::from(decode_key(
        &value,
        "private key",
    )?))
}

fn load_config(path: &Path) -> anyhow::Result<(Config, Keys)> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading config from {}", path.display()))?;
    let config: Config =
        toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
    validate_config(&config)?;
    let private = read_private_key(&config.private_key_file)?;
    let peer_public =
        x25519::PublicKey::from(decode_key(&config.peer.public_key, "peer public key")?);
    Ok((
        config,
        Keys {
            private,
            peer_public,
        },
    ))
}

fn validate_config(config: &Config) -> anyhow::Result<()> {
    if config.interface.is_empty() || config.interface.len() > 15 || config.interface.contains('/')
    {
        bail!("interface must be a Linux interface name of 1 to 15 characters");
    }
    if !(576..=9000).contains(&config.mtu) {
        bail!("mtu must be between 576 and 9000 bytes");
    }
    if config.peer.allowed_ips.is_empty() {
        bail!("peer.allowed_ips must contain at least one network");
    }
    if config.peer.persistent_keepalive == Some(0) {
        bail!("peer.persistent_keepalive must be greater than zero");
    }
    decode_key(&config.peer.public_key, "peer public key")?;
    Ok(())
}

fn address_in_peer_ranges(address: IpAddr, ranges: &[IpNet]) -> bool {
    ranges.iter().any(|range| range.contains(&address))
}

fn packet_source(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
        _ => None,
    }
}

fn packet_destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        6 if packet.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        _ => None,
    }
}

fn colors_enabled(is_terminal: bool) -> bool {
    is_terminal
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").as_deref() != Ok("dumb")
}

fn paint(text: &str, code: &str, enabled: bool) -> String {
    if enabled {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn print_overview(config: &Config, config_path: &Path) {
    let color = colors_enabled(io::stderr().is_terminal());
    let allowed_ips = config
        .peer
        .allowed_ips
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let endpoint = config.peer.endpoint.map_or_else(
        || "learned from authenticated peer traffic".to_owned(),
        |value| value.to_string(),
    );
    let keepalive = config.peer.persistent_keepalive.map_or_else(
        || "disabled".to_owned(),
        |seconds| format!("{seconds} seconds"),
    );
    let private_key_path = config.private_key_file.to_string_lossy();
    let config_path = config_path.to_string_lossy();

    eprintln!();
    eprintln!("{}", paint("webbox-gateway settings", "36;1", color));
    eprintln!(
        "  {:<22} {}",
        paint("Config file", "1", color),
        config_path.escape_debug()
    );
    eprintln!(
        "  {:<22} {}",
        paint("WireGuard listen", "1", color),
        config.listen
    );
    eprintln!(
        "  {:<22} {}",
        paint("TUN interface", "1", color),
        config.interface.escape_debug()
    );
    eprintln!(
        "  {:<22} {}",
        paint("Gateway address", "1", color),
        config.address
    );
    eprintln!("  {:<22} {} bytes", paint("MTU", "1", color), config.mtu);
    eprintln!("  {:<22} {}", paint("Peer endpoint", "1", color), endpoint);
    eprintln!(
        "  {:<22} {}",
        paint("Peer public key", "1", color),
        config.peer.public_key
    );
    eprintln!(
        "  {:<22} {}",
        paint("Peer allowed IPs", "1", color),
        allowed_ips
    );
    eprintln!(
        "  {:<22} {}",
        paint("Persistent keepalive", "1", color),
        keepalive
    );
    eprintln!(
        "  {:<22} {} (contents hidden)",
        paint("Private key file", "1", color),
        private_key_path.escape_debug()
    );
    eprintln!();
}

async fn run(config: Config, keys: Keys) -> anyhow::Result<()> {
    let mut tun_config = Configuration::default();
    tun_config.tun_name(&config.interface).mtu(config.mtu).up();
    match config.address {
        IpNet::V4(address) => {
            tun_config
                .address(address.addr())
                .netmask(address.netmask());
        }
        IpNet::V6(address) => {
            tun_config
                .address(address.addr())
                .destination(address.addr());
        }
    }
    let tun = tun::create_as_async(&tun_config)
        .context("creating TUN device (requires CAP_NET_ADMIN/root)")?;
    let (mut tun_reader, mut tun_writer) = tokio::io::split(tun);
    let socket = UdpSocket::bind(config.listen)
        .await
        .with_context(|| format!("binding WireGuard UDP socket at {}", config.listen))?;
    let mut endpoint = config.peer.endpoint;
    let mut tunnel = Tunn::new(
        keys.private,
        keys.peer_public,
        None,
        config.peer.persistent_keepalive,
        0,
        None,
    );
    let mut tun_packet = vec![0u8; usize::from(config.mtu) + 1];
    let mut udp_packet = vec![0u8; 65_535];
    let mut crypto_output = vec![0u8; 65_535];
    let mut timer = interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

    info!(listen = %config.listen, interface = %config.interface, address = %config.address, "WireGuard gateway started");

    loop {
        tokio::select! {
            read = tun_reader.read(&mut tun_packet) => {
                let size = read.context("reading packet from TUN interface")?;
                if size == 0 { continue; }
                let packet = &tun_packet[..size];
                let Some(destination) = packet_destination(packet) else {
                    debug!("dropping malformed IP packet from TUN");
                    continue;
                };
                if !address_in_peer_ranges(destination, &config.peer.allowed_ips) {
                    debug!(%destination, "dropping outbound packet outside peer allowed_ips");
                    continue;
                }
                let result = tunnel.encapsulate(packet, &mut crypto_output);
                if let TunnResult::WriteToNetwork(datagram) = result {
                    if let Some(target) = endpoint {
                        socket.send_to(datagram, target).await.context("sending encrypted WireGuard packet")?;
                    } else {
                        debug!("packet queued until peer endpoint is learned");
                    }
                }
            }
            received = socket.recv_from(&mut udp_packet) => {
                let (size, source) = received.context("receiving WireGuard UDP packet")?;
                let result = tunnel.decapsulate(Some(source.ip()), &udp_packet[..size], &mut crypto_output);
                let mut next = result;
                loop {
                    match next {
                        TunnResult::Done | TunnResult::Err(_) => break,
                        TunnResult::WriteToNetwork(datagram) => {
                            // A valid handshake initiation produces a handshake response (type 2).
                            // Rate-limit cookie replies and malformed packets must not move the peer endpoint.
                            if datagram.len() >= 4 && datagram[..4] == 2u32.to_le_bytes() {
                                endpoint = Some(source);
                            }
                            socket.send_to(datagram, source).await.context("sending WireGuard response")?;
                            next = tunnel.decapsulate(Some(source.ip()), &[], &mut crypto_output);
                        }
                        TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                            if packet_source(packet).is_some_and(|address| address_in_peer_ranges(address, &config.peer.allowed_ips)) {
                                endpoint = Some(source);
                                tun_writer.write_all(packet).await.context("writing decrypted packet to TUN")?;
                            } else {
                                debug!("dropping decrypted packet with source outside peer allowed_ips");
                            }
                            next = tunnel.decapsulate(Some(source.ip()), &[], &mut crypto_output);
                        }
                    }
                }
            }
            _ = timer.tick() => {
                if let TunnResult::WriteToNetwork(datagram) = tunnel.update_timers(&mut crypto_output) {
                    if let Some(target) = endpoint {
                        socket.send_to(datagram, target).await.context("sending WireGuard timer packet")?;
                    }
                }
            }
            signal = tokio::signal::ctrl_c() => {
                signal.context("waiting for shutdown signal")?;
                info!("shutdown signal received");
                break;
            }
        }
    }
    Ok(())
}

async fn run_cli() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_ansi(colors_enabled(io::stderr().is_terminal()))
        .init();
    let args = Args::parse();
    let (config, keys) = load_config(&args.config)?;
    if args.check_config {
        println!(
            "{} Configuration is valid.",
            paint("✓", "32;1", colors_enabled(io::stdout().is_terminal()))
        );
        return Ok(());
    }
    print_overview(&config, &args.config);
    run(config, keys).await
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "{} {error:#}",
                paint("error:", "31;1", colors_enabled(io::stderr().is_terminal()))
            );
            ExitCode::FAILURE
        }
    }
}
