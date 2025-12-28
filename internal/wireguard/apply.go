package wireguard

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
)


func ApplyConfig(config *types.RelayConfig) (*types.ApplyResult, error) {
	result := &types.ApplyResult{}

	// Ensure wireguard config directory exists
	if err := os.MkdirAll(types.WireGuardConfigDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create wireguard config directory: %w", err)
	}

	// Generate and write client interface config (wg0)
	clientConfig, err := GenerateClientInterfaceConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to generate client interface config: %w", err)
	}

	clientConfigPath := filepath.Join(types.WireGuardConfigDir, config.Relay.ClientInterface.Name+".conf")
	if err := writeConfigFile(clientConfigPath, clientConfig); err != nil {
		return nil, fmt.Errorf("failed to write client interface config: %w", err)
	}
	result.ConfigsWritten = append(result.ConfigsWritten, clientConfigPath)

	// Generate and write router interface config (wg1)
	routerConfig, err := GenerateRouterInterfaceConfig(config)
	if err != nil {
		return nil, fmt.Errorf("failed to generate router interface config: %w", err)
	}

	routerConfigPath := filepath.Join(types.WireGuardConfigDir, config.Relay.RouterInterface.Name+".conf")
	if err := writeConfigFile(routerConfigPath, routerConfig); err != nil {
		return nil, fmt.Errorf("failed to write router interface config: %w", err)
	}
	result.ConfigsWritten = append(result.ConfigsWritten, routerConfigPath)

	// Enable IP forwarding
	ipfwdWarning, err := EnableIPForwarding()
	if err != nil {
		return nil, fmt.Errorf("failed to enable IP forwarding: %w", err)
	}
	result.IPForwardEnabled = true
	if ipfwdWarning != "" {
		result.Warnings = append(result.Warnings, ipfwdWarning)
	}

	// Start WireGuard interfaces
	if err := StartInterface(config.Relay.RouterInterface.Name); err != nil {
		return nil, fmt.Errorf("failed to start router interface: %w", err)
	}
	result.InterfacesUp = append(result.InterfacesUp, config.Relay.RouterInterface.Name)

	if err := StartInterface(config.Relay.ClientInterface.Name); err != nil {
		return nil, fmt.Errorf("failed to start client interface: %w", err)
	}
	result.InterfacesUp = append(result.InterfacesUp, config.Relay.ClientInterface.Name)

	// Enable interfaces to start on boot (non-fatal)
	if err := EnableOnBoot(config.Relay.RouterInterface.Name); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("failed to enable %s on boot: %v", config.Relay.RouterInterface.Name, err))
	} else {
		result.BootEnabled = append(result.BootEnabled, config.Relay.RouterInterface.Name)
	}
	if err := EnableOnBoot(config.Relay.ClientInterface.Name); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("failed to enable %s on boot: %v", config.Relay.ClientInterface.Name, err))
	} else {
		result.BootEnabled = append(result.BootEnabled, config.Relay.ClientInterface.Name)
	}

	// Configure dnsmasq for split tunnel mode
	if config.Relay.RoutingMode == types.RoutingModeSplit {
		routerIP := getRouterIP(config)
		dnsResult, err := SetupDnsmasq(routerIP, config.Relay.ClientInterface.Name, config.PublicDNS)
		if err != nil {
			return nil, fmt.Errorf("failed to configure dnsmasq: %w", err)
		}
		result.Warnings = append(result.Warnings, dnsResult.Warnings...)
	}

	return result, nil
}

// getRouterIP determines the router's IP for DNS forwarding
func getRouterIP(config *types.RelayConfig) string {
	// Try client's configured DNS first - user likely entered router IP
	if len(config.Clients) > 0 && len(config.Clients[0].DNS) > 0 {
		dnsIP := net.ParseIP(config.Clients[0].DNS[0])
		if dnsIP != nil && dnsIP.To4() != nil && dnsIP.IsPrivate() {
			return dnsIP.String()
		}
	}

	// Derive from AllowedIPs - assume gateway at .1
	for _, cidr := range config.Router.AllowedIPs {
		ipStr := strings.Split(cidr, "/")[0]
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.To4() == nil {
			continue
		}
		parts := strings.Split(ipStr, ".")
		if len(parts) == 4 {
			return fmt.Sprintf("%s.%s.%s.1", parts[0], parts[1], parts[2])
		}
	}
	return types.DefaultRouterIP
}

func writeConfigFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0600)
}

// EnableIPForwarding enables IPv4 forwarding, returns warning if persistence fails
func EnableIPForwarding() (warning string, err error) {
	// Enable temporarily
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0644); err != nil {
		return "", fmt.Errorf("failed to enable IP forwarding: %w", err)
	}

	// Make persistent via sysctl.conf
	sysctlConf := "/etc/sysctl.d/99-wireguard-relay.conf"
	content := "# WireGuard relay IP forwarding\nnet.ipv4.ip_forward = 1\n"
	if err := os.WriteFile(sysctlConf, []byte(content), 0644); err != nil {
		warning = fmt.Sprintf("could not make IP forwarding persistent: %v", err)
	}

	return warning, nil
}

func StartInterface(name string) error {
	// Try to bring down first - error ignored since interface may not exist yet
	downCmd := exec.Command("wg-quick", "down", name)
	downCmd.Run()

	// Bring up the interface
	upCmd := exec.Command("wg-quick", "up", name)
	upCmd.Stdout = os.Stdout
	upCmd.Stderr = os.Stderr
	if err := upCmd.Run(); err != nil {
		return fmt.Errorf("wg-quick up %s failed: %w", name, err)
	}

	return nil
}

// SyncInterface hot-reloads config without disrupting existing connections.
func SyncInterface(name string) error {
	// Strip PostUp/PostDown which wg can't parse
	stripCmd := exec.Command("wg-quick", "strip", name)
	strippedConfig, err := stripCmd.Output()
	if err != nil {
		return fmt.Errorf("wg-quick strip %s failed: %w", name, err)
	}

	// /dev/stdin is Linux-specific but so is wg-quick
	syncCmd := exec.Command("wg", "syncconf", name, "/dev/stdin")
	stdin, err := syncCmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("failed to create stdin pipe: %w", err)
	}

	syncCmd.Stdout = os.Stdout
	syncCmd.Stderr = os.Stderr

	if err := syncCmd.Start(); err != nil {
		return fmt.Errorf("wg syncconf %s failed to start: %w", name, err)
	}

	if _, err := stdin.Write(strippedConfig); err != nil {
		return fmt.Errorf("failed to write config to wg: %w", err)
	}
	stdin.Close()

	if err := syncCmd.Wait(); err != nil {
		return fmt.Errorf("wg syncconf %s failed: %w", name, err)
	}

	return nil
}

func EnableOnBoot(name string) error {
	cmd := exec.Command("systemctl", "enable", "wg-quick@"+name)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to enable wg-quick@%s: %w", name, err)
	}
	return nil
}

func GetClientAllowedIPs(config *types.RelayConfig) string {
	relayIP := strings.Split(config.Relay.ClientInterface.Address, "/")[0]
	return ComputeClientAllowedIPs(config.Relay.RoutingMode, config.Router.AllowedIPs, relayIP)
}

// ComputeClientAllowedIPs returns AllowedIPs for client configs.
// Split: router networks + relay IP for DNS. Full: all traffic.
func ComputeClientAllowedIPs(routingMode string, routerAllowedIPs []string, relayIP string) string {
	if routingMode == types.RoutingModeSplit {
		allowedIPs := append([]string{}, routerAllowedIPs...)
		allowedIPs = append(allowedIPs, relayIP+"/32")
		return strings.Join(allowedIPs, ", ")
	}
	return "0.0.0.0/0, ::/0"
}

func WriteClientConfigs(config *types.RelayConfig, outputDir string) error {
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	relayEndpoint := fmt.Sprintf("%s:%d", config.Relay.IPv4Address, config.Relay.ClientInterface.ListenPort)
	allowedIPs := GetClientAllowedIPs(config)

	// Override DNS for split tunnel mode (use relay's dnsmasq)
	splitTunnelDNS := ""
	if config.Relay.RoutingMode == types.RoutingModeSplit {
		splitTunnelDNS = strings.Split(config.Relay.ClientInterface.Address, "/")[0]
	}

	for _, client := range config.Clients {
		// For split tunnel, override client DNS to use relay's dnsmasq
		clientCopy := client
		if splitTunnelDNS != "" {
			clientCopy.DNS = []string{splitTunnelDNS}
		}

		clientConfig, err := GenerateClientConfig(&clientCopy, config.Relay.ClientInterface.PublicKey, relayEndpoint, allowedIPs)
		if err != nil {
			return fmt.Errorf("failed to generate config for %s: %w", client.Name, err)
		}

		// Sanitize client name for filename
		safeName := strings.ReplaceAll(client.Name, " ", "_")
		safeName = strings.ReplaceAll(safeName, "/", "_")

		configPath := filepath.Join(outputDir, safeName+".conf")
		if err := os.WriteFile(configPath, []byte(clientConfig), 0600); err != nil {
			return fmt.Errorf("failed to write config for %s: %w", client.Name, err)
		}

		fmt.Printf("Written client config: %s\n", configPath)
	}

	return nil
}

func PrintSummary(config *types.RelayConfig) {
	fmt.Println("\n" + strings.Repeat("=", 60))
	fmt.Println("WireGuard Relay Setup Complete")
	fmt.Println(strings.Repeat("=", 60))

	fmt.Println("\nRelay Server Configuration:")
	fmt.Printf("  Client interface: %s (listening on %s:%d)\n",
		config.Relay.ClientInterface.Name,
		config.Relay.IPv4Address,
		config.Relay.ClientInterface.ListenPort)
	fmt.Printf("  Router interface: %s\n", config.Relay.RouterInterface.Name)

	fmt.Println("\nRouter Connection:")
	fmt.Printf("  Endpoint: %s\n", config.Router.Endpoint)

	fmt.Printf("\nClients configured: %d\n", len(config.Clients))
	for _, client := range config.Clients {
		fmt.Printf("  - %s: %s\n", client.Name, client.Address)
	}
}
