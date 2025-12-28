package wireguard

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

type BaseInterface struct {
	PrivateKey string
	Address    []string
	ListenPort int
}

type BasePeer struct {
	PublicKey           string
	PresharedKey        string
	AllowedIPs          []string
	Endpoint            string
	PersistentKeepalive int
}

// WgConfig represents a single-peer WireGuard config (FritzBox, client, wg1)
type WgConfig struct {
	Interface WgInterface
	Peer      BasePeer
}

type WgInterface struct {
	BaseInterface
	DNS []string
}

// Wg0Config represents wg0.conf (multi-peer, has PostUp/PostDown)
type Wg0Config struct {
	Interface Wg0Interface
	Peers     []Wg0Peer
}

type Wg0Interface struct {
	BaseInterface
	PostUp        string
	PostDown      string
	RoutingMode   string
	IPv4Interface string
}

type Wg0Peer struct {
	BasePeer
	Name string // from comment above peer section
}

func ParseWgConfigFile(path string) (*WgConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	return parseWgConfigFromScanner(bufio.NewScanner(file))
}

func ParseWgConfigString(content string) (*WgConfig, error) {
	return parseWgConfigFromScanner(bufio.NewScanner(strings.NewReader(content)))
}

func parseWgConfigFromScanner(scanner *bufio.Scanner) (*WgConfig, error) {
	config := &WgConfig{}
	var currentSection string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if line == "[Interface]" {
			currentSection = "interface"
			continue
		}
		if line == "[Peer]" {
			currentSection = "peer"
			continue
		}

		key, value := parseKeyValue(line)
		if key == "" {
			continue
		}

		switch currentSection {
		case "interface":
			if err := parseBaseInterface(&config.Interface.BaseInterface, key, value); err != nil {
				return nil, err
			}
			if key == "DNS" {
				for _, dns := range strings.Split(value, ",") {
					config.Interface.DNS = append(config.Interface.DNS, strings.TrimSpace(dns))
				}
			}
		case "peer":
			if err := parseBasePeer(&config.Peer, key, value); err != nil {
				return nil, err
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading config: %w", err)
	}

	return config, nil
}

func ParseWg0ConfigFile(path string) (*Wg0Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	return parseWg0FromScanner(bufio.NewScanner(file))
}

func parseWg0FromScanner(scanner *bufio.Scanner) (*Wg0Config, error) {
	config := &Wg0Config{}
	var currentSection string
	var currentPeer *Wg0Peer
	var lastComment string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if strings.HasPrefix(line, "#") {
			comment := strings.TrimSpace(strings.TrimPrefix(line, "#"))
			// Parse metadata comments (e.g., "# RoutingMode = full", "# IPv4Interface = eth0")
			if strings.Contains(comment, "=") {
				parts := strings.SplitN(comment, "=", 2)
				if len(parts) == 2 {
					key := strings.TrimSpace(parts[0])
					value := strings.TrimSpace(parts[1])
					switch key {
					case "RoutingMode":
						config.Interface.RoutingMode = value
						continue // Don't use metadata as peer name
					case "IPv4Interface":
						config.Interface.IPv4Interface = value
						continue // Don't use metadata as peer name
					}
				}
			}
			lastComment = comment
			continue
		}

		if line == "" {
			continue
		}

		if line == "[Interface]" {
			currentSection = "interface"
			lastComment = ""
			continue
		}
		if line == "[Peer]" {
			if currentPeer != nil {
				config.Peers = append(config.Peers, *currentPeer)
			}
			currentPeer = &Wg0Peer{}
			currentPeer.Name = lastComment
			currentSection = "peer"
			lastComment = ""
			continue
		}

		key, value := parseKeyValue(line)
		if key == "" {
			continue
		}

		switch currentSection {
		case "interface":
			if err := parseBaseInterface(&config.Interface.BaseInterface, key, value); err != nil {
				return nil, err
			}
			switch key {
			case "PostUp":
				config.Interface.PostUp = value
			case "PostDown":
				config.Interface.PostDown = value
			}
		case "peer":
			if currentPeer != nil {
				if err := parseBasePeer(&currentPeer.BasePeer, key, value); err != nil {
					return nil, err
				}
			}
		}
	}

	if currentPeer != nil {
		config.Peers = append(config.Peers, *currentPeer)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading config: %w", err)
	}

	return config, nil
}

func parseKeyValue(line string) (string, string) {
	parts := strings.SplitN(line, "=", 2)
	if len(parts) != 2 {
		return "", ""
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
}

func parseBaseInterface(iface *BaseInterface, key, value string) error {
	switch key {
	case "PrivateKey":
		iface.PrivateKey = value
	case "Address":
		for _, addr := range strings.Split(value, ",") {
			iface.Address = append(iface.Address, strings.TrimSpace(addr))
		}
	case "ListenPort":
		if _, err := fmt.Sscanf(value, "%d", &iface.ListenPort); err != nil {
			return fmt.Errorf("invalid ListenPort %q: %w", value, err)
		}
	}
	return nil
}

func parseBasePeer(peer *BasePeer, key, value string) error {
	switch key {
	case "PublicKey":
		peer.PublicKey = value
	case "PresharedKey":
		peer.PresharedKey = value
	case "AllowedIPs":
		for _, ip := range strings.Split(value, ",") {
			peer.AllowedIPs = append(peer.AllowedIPs, strings.TrimSpace(ip))
		}
	case "Endpoint":
		peer.Endpoint = value
	case "PersistentKeepalive":
		if _, err := fmt.Sscanf(value, "%d", &peer.PersistentKeepalive); err != nil {
			return fmt.Errorf("invalid PersistentKeepalive %q: %w", value, err)
		}
	}
	return nil
}

func isIPv4(addr string) bool {
	ipStr := strings.Split(addr, "/")[0]
	ip := net.ParseIP(ipStr)
	return ip != nil && ip.To4() != nil
}

func (c *WgConfig) GetIPv4Address() string {
	for _, addr := range c.Interface.Address {
		if isIPv4(addr) {
			return addr
		}
	}
	return ""
}

func (c *WgConfig) GetIPv6Address() string {
	for _, addr := range c.Interface.Address {
		if !isIPv4(addr) {
			return addr
		}
	}
	return ""
}

func (c *WgConfig) GetIPv4AllowedIPs() []string {
	var result []string
	for _, ip := range c.Peer.AllowedIPs {
		if isIPv4(ip) {
			result = append(result, ip)
		}
	}
	return result
}

func (c *Wg0Config) GetUsedClientIPs() []string {
	var ips []string
	for _, peer := range c.Peers {
		for _, ip := range peer.AllowedIPs {
			ips = append(ips, strings.Split(ip, "/")[0])
		}
	}
	return ips
}

