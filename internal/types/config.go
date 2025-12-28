package types

// Routing mode constants
const (
	RoutingModeSplit      = "split"      // Only router LAN through VPN
	RoutingModeFullTunnel = "full"       // All traffic through VPN, internet exits at relay
)

type RelayConfig struct {
	Router    RouterConfig
	Relay     RelayServerConfig
	Clients   []ClientConfig
	PublicDNS []string
}

type RouterConfig struct {
	PublicKey    string
	Endpoint     string
	AllowedIPs   []string
	PresharedKey string
}

type RelayServerConfig struct {
	IPv4Interface   string
	IPv4Address     string
	RoutingMode     string
	RouterInterface WGInterfaceConfig // wg1 - connects to router
	ClientInterface WGInterfaceConfig // wg0 - accepts client connections
}

type WGInterfaceConfig struct {
	Name       string
	PrivateKey string
	PublicKey  string
	Address    string
	ListenPort int // 0 = don't listen
}

type ClientConfig struct {
	Name         string
	PrivateKey   string
	PublicKey    string
	PresharedKey string
	Address      string
	DNS          []string
}

type KeyPair struct {
	PrivateKey string
	PublicKey  string
}
