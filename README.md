# wg-relay

A WireGuard relay server that enables IPv4 clients to connect to a FritzBox router's IPv6-only WireGuard endpoint.

Designed for Linux, tested on Debian 12.

## Problem Statement

Your FritzBox can run a WireGuard server, but it may only have an IPv6 address (based on ISP and contract). When you're on an IPv4-only network (some mobile networks, hotel wifi, etc.), you will not be able to reach the FritzBox.

This tool helps set up a VPS as a relay. A cheap (or even free) VPS will most likely be enough, as long as it has both, an IPv4 and IPv6 address. The relay accepts IPv4 connections from your devices (`wg0`) and forwards traffic to your FritzBox over IPv6 (`wg1`).

## Prerequisites

The tool checks the following requirements before starting:

| Package         | Required For          | Install                       |
|-----------------|-----------------------|-------------------------------|
| wireguard-tools | wg, wg-quick commands | `apt install wireguard-tools` |
| iptables        | Packet forwarding/NAT | `apt install iptables`        |
| dnsmasq         | Split tunnel DNS      | `apt install dnsmasq`         |

Kernel requirements:
- Linux 5.6+ (WireGuard built-in) OR
- wireguard kernel module (`modprobe wireguard`)

## Running

Download from [releases](https://github.com/ByteSizedMarius/fritzbox-wireguard-relay/releases).

**Warning:** Back up your system before running. This tool modifies system configurations and may break existing setups. Use at your own risk.

```bash
./wg-relay setup
```

Options:
- `-public-dns <ip,ip>` - Two public DNS servers for split tunnel dnsmasq (default: Quad9)

Or build manually:
```bash
git clone https://github.com/ByteSizedMarius/fritzbox-wireguard-relay.git
cd fritzbox-wireguard-relay
go build -o wg-relay ./cmd/wg-relay
```

Performs:
1. Prerequisite checks (root, wireguard-tools, iptables, kernel module)
2. Network interface detection
3. FritzBox config import (paste the downloaded .conf)
4. Key generation (wg0 keys, client keys, PSKs)
5. Config file generation and deployment
6. Interface startup and enablement
7. If split tunnel: dnsmasq configuration

## Mode Comparison

The setup wizard offers two routing modes. Full tunnel routes all traffic through the VPN, while split tunnel only routes traffic destined for your home network.

| Aspect                    | Full Tunnel               | Split Tunnel                      |
|---------------------------|---------------------------|-----------------------------------|
| Client AllowedIPs         | `0.0.0.0/0, ::/0`         | `192.168.178.0/24, 10.0.1.1/32`   |
| Client DNS                | FritzBox (192.168.178.1)  | Relay dnsmasq (10.0.1.1)          |
| Internet traffic route    | Client → Relay → Internet | Direct (bypasses VPN)             |
| Home LAN traffic route    | Client → Relay → FritzBox | Client → Relay → FritzBox         |
| Your public IP (internet) | Relay's IP                | Your real IP                      |
| Relay bandwidth usage     | All traffic               | Only home LAN traffic             |
| Additional software       | None                      | dnsmasq                           |
| DNS for external domains  | Via FritzBox              | Via Quad9, configurable (dnsmasq) |
| DNS for fritz.box         | Via FritzBox              | Via FritzBox (only FB IPs + *.fritz.box routed through VPN) |

## Adding a Client

The setup wizard prompts for initial clients, but you can add more afterwards:

```bash
./wg-relay add-client -name "phone"
```

Options:
- `-name <name>` - Client name (required)
- `-endpoint <ip:port>` - Relay endpoint (required if no existing clients)
- `-dns <servers>` - Comma-separated DNS servers (overrides default Quad9)

Performs:
1. Parses existing `/etc/wireguard/wg0.conf`
2. Reads RoutingMode from config metadata
3. Calculates next available IP (10.0.1.3, 10.0.1.4, ...)
4. Generates client keypair and PSK
5. Appends `[Peer]` section to wg0.conf
6. Hot-reloads wg0 interface
7. Generates client config with appropriate AllowedIPs/DNS for routing mode
8. Outputs config file path

## Troubleshooting

### VPS can't reach FritzBox's IPv6 endpoint

Some VPS providers assign IPv6 via DHCPv6, which can expire or fail on boot. Configure a static IPv6 address instead (check your provider's documentation).

### Routing specific domains through the VPN

In split tunnel mode, dnsmasq handles DNS. To route queries for specific domains through your home network (e.g., to a local DNS server), add entries to `/etc/dnsmasq.d/wg-relay.conf`:

```ini
server=/example.com/<dns-server-ip>
```

This forwards all `*.example.com` queries to a DNS server on your home network (e.g., Pi-hole, Unbound), while other queries continue to use the configured public DNS.

Restart dnsmasq after changes: `systemctl restart dnsmasq`