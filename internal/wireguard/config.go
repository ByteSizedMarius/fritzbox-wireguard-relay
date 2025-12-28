package wireguard

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/network"
	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
)

// WireGuard config templates
const clientInterfaceTemplate = `[Interface]
# Relay client-facing interface ({{ .Name }})
# RoutingMode = {{ .RoutingMode }}
# IPv4Interface = {{ .IPv4Interface }}
PrivateKey = {{ .PrivateKey }}
Address = {{ .Address }}
ListenPort = {{ .ListenPort }}
PostUp = {{ .PostUp }}
PostDown = {{ .PostDown }}
{{ range .Peers }}
[Peer]
# {{ .Name }}
PublicKey = {{ .PublicKey }}
PresharedKey = {{ .PresharedKey }}
AllowedIPs = {{ .AllowedIPs }}
{{ end }}`

const routerInterfaceTemplate = `[Interface]
# Relay router-facing interface (wg1)
PrivateKey = {{ .PrivateKey }}
Address = {{ .Address }}

[Peer]
# Router
PublicKey = {{ .RouterPublicKey }}
{{ if .PresharedKey }}PresharedKey = {{ .PresharedKey }}
{{ end }}Endpoint = {{ .RouterEndpoint }}
AllowedIPs = {{ .AllowedIPs }}
PersistentKeepalive = 25`

const clientConfigTemplate = `[Interface]
# {{ .Name }}
PrivateKey = {{ .PrivateKey }}
Address = {{ .Address }}
DNS = {{ .DNS }}

[Peer]
# Relay Server
PublicKey = {{ .RelayPublicKey }}
PresharedKey = {{ .PresharedKey }}
Endpoint = {{ .RelayEndpoint }}
AllowedIPs = {{ .AllowedIPs }}
PersistentKeepalive = 25`

// ClientInterfaceData holds data for the client-facing interface template
type ClientInterfaceData struct {
	Name          string
	PrivateKey    string
	Address       string
	ListenPort    int
	RoutingMode   string
	IPv4Interface string
	PostUp        string
	PostDown      string
	Peers         []PeerData
}

// PeerData holds data for a peer section
type PeerData struct {
	Name         string
	PublicKey    string
	PresharedKey string
	AllowedIPs   string
}

// RouterInterfaceData holds data for the router-facing interface template
type RouterInterfaceData struct {
	PrivateKey      string
	Address         string
	RouterPublicKey string
	RouterEndpoint  string
	AllowedIPs      string
	PresharedKey    string
}

// ClientConfigData holds data for client config template
type ClientConfigData struct {
	Name           string
	PrivateKey     string
	Address        string
	DNS            string
	RelayPublicKey string
	PresharedKey   string
	RelayEndpoint  string
	AllowedIPs     string
}

// GenerateClientInterfaceConfig generates the wg0.conf for client-facing interface
func GenerateClientInterfaceConfig(config *types.RelayConfig) (string, error) {
	tmpl, err := template.New("client_interface").Parse(clientInterfaceTemplate)
	if err != nil {
		return "", fmt.Errorf("failed to parse template: %w", err)
	}

	// Build peer data from clients
	var peers []PeerData
	for _, client := range config.Clients {
		peers = append(peers, PeerData{
			Name:         client.Name,
			PublicKey:    client.PublicKey,
			PresharedKey: client.PresharedKey,
			AllowedIPs:   client.Address,
		})
	}

	routingMode := config.Relay.RoutingMode
	if routingMode == "" {
		routingMode = types.RoutingModeFullTunnel
	}

	wg0 := config.Relay.ClientInterface.Name
	wg1 := config.Relay.RouterInterface.Name
	postUp, postDown := buildIptablesRules(wg0, wg1, routingMode, config.Relay.IPv4Interface, config.Relay.ClientInterface.Address)

	data := ClientInterfaceData{
		Name:          wg0,
		PrivateKey:    config.Relay.ClientInterface.PrivateKey,
		Address:       config.Relay.ClientInterface.Address,
		ListenPort:    config.Relay.ClientInterface.ListenPort,
		RoutingMode:   routingMode,
		IPv4Interface: config.Relay.IPv4Interface,
		PostUp:        postUp,
		PostDown:      postDown,
		Peers:         peers,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return buf.String(), nil
}

func buildIptablesRules(wg0, wg1, routingMode, physIface, clientAddr string) (postUp, postDown string) {
	// Base rules: forward between client interface (wg0) and router interface (wg1)
	upRules := []string{
		fmt.Sprintf("iptables -A FORWARD -i %s -o %s -j ACCEPT", wg0, wg1),
		fmt.Sprintf("iptables -A FORWARD -i %s -o %s -j ACCEPT", wg1, wg0),
		fmt.Sprintf("iptables -t nat -A POSTROUTING -o %s -j MASQUERADE", wg1),
	}
	downRules := []string{
		fmt.Sprintf("iptables -D FORWARD -i %s -o %s -j ACCEPT", wg0, wg1),
		fmt.Sprintf("iptables -D FORWARD -i %s -o %s -j ACCEPT", wg1, wg0),
		fmt.Sprintf("iptables -t nat -D POSTROUTING -o %s -j MASQUERADE", wg1),
	}

	// Full tunnel: also forward to physical interface for internet access
	if routingMode == types.RoutingModeFullTunnel {
		clientSubnet := network.SubnetFromCIDR(clientAddr)
		upRules = append(upRules,
			fmt.Sprintf("iptables -A FORWARD -i %s -o %s -j ACCEPT", wg0, physIface),
			fmt.Sprintf("iptables -A FORWARD -i %s -o %s -m state --state RELATED,ESTABLISHED -j ACCEPT", physIface, wg0),
			fmt.Sprintf("iptables -t nat -A POSTROUTING -s %s -o %s -j MASQUERADE", clientSubnet, physIface),
		)
		downRules = append(downRules,
			fmt.Sprintf("iptables -D FORWARD -i %s -o %s -j ACCEPT", wg0, physIface),
			fmt.Sprintf("iptables -D FORWARD -i %s -o %s -m state --state RELATED,ESTABLISHED -j ACCEPT", physIface, wg0),
			fmt.Sprintf("iptables -t nat -D POSTROUTING -s %s -o %s -j MASQUERADE", clientSubnet, physIface),
		)
	}

	return strings.Join(upRules, "; "), strings.Join(downRules, "; ")
}

// GenerateRouterInterfaceConfig generates the wg1.conf for router-facing interface
func GenerateRouterInterfaceConfig(config *types.RelayConfig) (string, error) {
	tmpl, err := template.New("router_interface").Parse(routerInterfaceTemplate)
	if err != nil {
		return "", fmt.Errorf("failed to parse template: %w", err)
	}

	data := RouterInterfaceData{
		PrivateKey:      config.Relay.RouterInterface.PrivateKey,
		Address:         config.Relay.RouterInterface.Address,
		RouterPublicKey: config.Router.PublicKey,
		RouterEndpoint:  config.Router.Endpoint,
		AllowedIPs:      strings.Join(config.Router.AllowedIPs, ", "),
		PresharedKey:    config.Router.PresharedKey,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return buf.String(), nil
}

// GenerateClientConfig generates a client configuration file
func GenerateClientConfig(client *types.ClientConfig, relayPublicKey, relayEndpoint, allowedIPs string) (string, error) {
	tmpl, err := template.New("client_config").Parse(clientConfigTemplate)
	if err != nil {
		return "", fmt.Errorf("failed to parse template: %w", err)
	}

	data := ClientConfigData{
		Name:           client.Name,
		PrivateKey:     client.PrivateKey,
		Address:        client.Address,
		DNS:            strings.Join(client.DNS, ", "),
		RelayPublicKey: relayPublicKey,
		PresharedKey:   client.PresharedKey,
		RelayEndpoint:  relayEndpoint,
		AllowedIPs:     allowedIPs,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return buf.String(), nil
}
