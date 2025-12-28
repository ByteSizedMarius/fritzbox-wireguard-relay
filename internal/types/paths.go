package types

// Paths
const (
	WireGuardConfigDir = "/etc/wireguard"
	Wg0ConfigPath      = "/etc/wireguard/wg0.conf"
	Wg1ConfigPath      = "/etc/wireguard/wg1.conf"
	DnsmasqConfigPath  = "/etc/dnsmasq.d/wg-relay.conf"
	ClientConfigsDir   = "wg-relay-clients"
)

// Network
const (
	ClientSubnetMask = 24
	DefaultRouterIP  = "192.168.178.1"
)

// DNS - Quad9
const (
	DefaultDNSPrimary   = "9.9.9.11"
	DefaultDNSSecondary = "149.112.112.11"
)
