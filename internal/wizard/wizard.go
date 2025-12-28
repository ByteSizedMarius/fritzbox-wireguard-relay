package wizard

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/checks"
	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/network"
	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/wireguard"
)

func RunSetupWizard(publicDNS []string) error {
	PrintHeader("WireGuard Relay Setup Wizard")

	fmt.Println("This wizard will help you set up a WireGuard relay server.")
	fmt.Println("The relay will allow IPv4 clients to connect to an IPv6-only")
	fmt.Println("WireGuard server (e.g., on your FritzBox router).")
	fmt.Println()

	// Step 1: Run prerequisite checks
	if err := runPrerequisiteChecks(); err != nil {
		return err
	}

	// Step 2: Select network interface
	selectedIface, ipv4Addr, err := selectNetworkInterface()
	if err != nil {
		return err
	}

	// Step 3: FritzBox Setup
	parsedConfig := runFritzBoxImportFlow()
	if parsedConfig == nil {
		return fmt.Errorf("FritzBox import cancelled")
	}

	// Build the complete configuration
	config, err := buildRelayConfig(selectedIface, ipv4Addr, parsedConfig)
	if err != nil {
		return err
	}
	config.PublicDNS = publicDNS

	// Step 6: Review and confirm
	if !reviewAndConfirm(config) {
		fmt.Println("Setup cancelled.")
		return nil
	}

	// Step 7: Apply configuration
	return applyConfiguration(config)
}

func runPrerequisiteChecks() error {
	PrintSubHeader("Step 1: Checking Prerequisites")

	results := checks.RunAllChecks()
	fmt.Print(checks.FormatResults(results))

	if !checks.AllChecksPassed(results) {
		PrintError("Some prerequisite checks failed. Please fix the issues above and try again.")
		return fmt.Errorf("prerequisite checks failed")
	}

	PrintSuccess("All prerequisite checks passed!")
	return nil
}

func selectNetworkInterface() (network.InterfaceInfo, string, error) {
	PrintSubHeader("Step 2: Network Interface Detection")

	ifaces, err := network.GetInterfacesWithIPv4()
	if err != nil {
		return network.InterfaceInfo{}, "", fmt.Errorf("failed to get network interfaces: %w", err)
	}

	if len(ifaces) == 0 {
		PrintError("No network interfaces with IPv4 addresses found.")
		return network.InterfaceInfo{}, "", fmt.Errorf("no IPv4 interfaces found")
	}

	network.PrintInterfaces(ifaces)

	var ifaceOptions []string
	for _, iface := range ifaces {
		ifaceOptions = append(ifaceOptions, fmt.Sprintf("%s (%s)", iface.Name, strings.Join(iface.IPv4Addrs, ", ")))
	}

	selectedIdx := PromptSelect("Select the network interface for client connections:", ifaceOptions, 0)
	selectedIface := ifaces[selectedIdx]

	ipv4Addr := ""
	if len(selectedIface.IPv4Addrs) > 0 {
		ip, _, _ := net.ParseCIDR(selectedIface.IPv4Addrs[0])
		if ip != nil {
			ipv4Addr = ip.String()
		}
	}

	fmt.Printf("\nUsing interface %s with IP %s\n", selectedIface.Name, ipv4Addr)
	return selectedIface, ipv4Addr, nil
}

func buildRelayConfig(selectedIface network.InterfaceInfo, ipv4Addr string, parsedConfig *wireguard.WgConfig) (*types.RelayConfig, error) {
	relayRouterIP := network.StripCIDR(parsedConfig.GetIPv4Address())
	relayClientIP, relayClientAddr := calculateClientNetwork(relayRouterIP)

	clientListenPort := PromptIntRange("Listen port for client connections", 51820, 1024, 65535)

	clientIfaceKeys, routerIfaceKeys, err := generateKeys(parsedConfig.Interface.PrivateKey)
	if err != nil {
		return nil, err
	}

	clients, routingMode, err := configureClients(relayClientIP)
	if err != nil {
		return nil, err
	}

	return &types.RelayConfig{
		Router: types.RouterConfig{
			PublicKey:    parsedConfig.Peer.PublicKey,
			Endpoint:     parsedConfig.Peer.Endpoint,
			AllowedIPs:   parsedConfig.GetIPv4AllowedIPs(),
			PresharedKey: parsedConfig.Peer.PresharedKey,
		},
		Relay: types.RelayServerConfig{
			IPv4Interface: selectedIface.Name,
			IPv4Address:   ipv4Addr,
			RoutingMode:   routingMode,
			RouterInterface: types.WGInterfaceConfig{
				Name:       "wg1",
				PrivateKey: routerIfaceKeys.PrivateKey,
				PublicKey:  routerIfaceKeys.PublicKey,
				Address:    parsedConfig.GetIPv4Address(),
				ListenPort: 0,
			},
			ClientInterface: types.WGInterfaceConfig{
				Name:       "wg0",
				PrivateKey: clientIfaceKeys.PrivateKey,
				PublicKey:  clientIfaceKeys.PublicKey,
				Address:    relayClientAddr,
				ListenPort: clientListenPort,
			},
		},
		Clients: clients,
	}, nil
}

// calculateClientNetwork determines the client network based on router IP.
// Places clients in a separate /24 from the router to avoid IP conflicts.
// E.g., router at 192.168.178.x -> clients at 192.168.179.x
func calculateClientNetwork(relayRouterIP string) (string, string) {
	routerNetParts := strings.Split(relayRouterIP, ".")
	if len(routerNetParts) == 4 {
		var secondOctet, thirdOctet int
		fmt.Sscanf(routerNetParts[1], "%d", &secondOctet)
		fmt.Sscanf(routerNetParts[2], "%d", &thirdOctet)

		nextOctet := thirdOctet + 1
		if nextOctet > 254 {
			// Avoid .0 and .255 networks by incrementing second octet instead
			secondOctet = (secondOctet + 1) % 256
			nextOctet = 1
		}
		relayClientIP := fmt.Sprintf("%s.%d.%d.1", routerNetParts[0], secondOctet, nextOctet)
		return relayClientIP, relayClientIP + "/24"
	}
	return "10.0.2.1", "10.0.2.1/24"
}

func generateKeys(routerIfacePrivateKey string) (*types.KeyPair, *types.KeyPair, error) {
	PrintSubHeader("Step 4: Generating WireGuard Keys")
	fmt.Println("Generating key pairs for relay interfaces...")

	clientIfaceKeys, err := wireguard.GenerateKeyPair()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate client interface keys: %w", err)
	}
	fmt.Println("  Generated keys for client interface (wg0)")

	var routerIfaceKeys *types.KeyPair
	if routerIfacePrivateKey != "" {
		publicKey, err := wireguard.DerivePublicKey(routerIfacePrivateKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to derive public key: %w", err)
		}
		routerIfaceKeys = &types.KeyPair{
			PrivateKey: routerIfacePrivateKey,
			PublicKey:  publicKey,
		}
		fmt.Println("  Using keys from FritzBox config for router interface (wg1)")
	} else {
		routerIfaceKeys, err = wireguard.GenerateKeyPair()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate router interface keys: %w", err)
		}
		fmt.Println("  Generated keys for router interface (wg1)")
	}

	return clientIfaceKeys, routerIfaceKeys, nil
}

func configureClients(relayClientIP string) ([]types.ClientConfig, string, error) {
	PrintSubHeader("Step 5: Client Configuration")

	numClients := PromptIntRange("Number of client configurations to generate", 1, 1, 250)

	fmt.Println()
	fmt.Println("DNS servers that VPN clients will use when connected.")
	fmt.Println("Use your router's IP (e.g., 192.168.178.1) for local + internet access.")
	dnsServers := PromptString("DNS servers", "192.168.178.1")
	dnsList := strings.Split(dnsServers, ",")
	for i := range dnsList {
		dnsList[i] = strings.TrimSpace(dnsList[i])
	}

	// Routing mode selection
	routingMode, err := selectRoutingMode()
	if err != nil {
		return nil, "", err
	}

	// Generate client configurations
	fmt.Println("\nGenerating client configurations...")

	clientBaseIP := net.ParseIP(relayClientIP)
	if clientBaseIP == nil {
		return nil, "", fmt.Errorf("invalid relay client IP")
	}

	currentIP := network.NextIP(clientBaseIP.To4())
	var clients []types.ClientConfig

	for i := 0; i < numClients; i++ {
		clientKeys, err := wireguard.GenerateKeyPair()
		if err != nil {
			return nil, "", fmt.Errorf("failed to generate keys for client %d: %w", i+1, err)
		}

		psk, err := wireguard.GeneratePreSharedKey()
		if err != nil {
			return nil, "", fmt.Errorf("failed to generate preshared key for client %d: %w", i+1, err)
		}

		clientName := fmt.Sprintf("client%d", i+1)
		customName := PromptString(fmt.Sprintf("Name for client %d", i+1), clientName)

		clients = append(clients, types.ClientConfig{
			Name:         customName,
			PrivateKey:   clientKeys.PrivateKey,
			PublicKey:    clientKeys.PublicKey,
			PresharedKey: psk,
			Address:      fmt.Sprintf("%s/32", currentIP.String()),
			DNS:          dnsList,
		})

		fmt.Printf("  Generated: %s (%s)\n", customName, currentIP.String())
		currentIP = network.NextIP(currentIP)
	}

	return clients, routingMode, nil
}

func selectRoutingMode() (string, error) {
	fmt.Println()
	fmt.Println("Routing mode determines how client internet traffic is handled:")
	routingOptions := []string{
		"Full tunnel - All traffic through VPN, internet exits at relay (recommended)",
		"Split tunnel - Only router LAN through VPN, internet bypasses VPN",
	}
	fmt.Println()
	fmt.Println("  Full tunnel:")
	fmt.Println("    + All traffic encrypted")
	fmt.Println("    + Relay's IP for internet")
	fmt.Println("    - Slightly higher latency")
	fmt.Println()
	fmt.Println("  Split tunnel:")
	fmt.Println("    + Fastest, only encrypts LAN traffic")
	fmt.Println("    - Real IP visible for internet traffic")
	fmt.Println("    - Potential DNS leaks")
	fmt.Println()

	routingModeIdx := PromptSelect("Select routing mode:", routingOptions, 0)
	routingMode := types.RoutingModeFullTunnel

	if routingModeIdx == 1 {
		routingMode = types.RoutingModeSplit

		fmt.Println()
		fmt.Println("Split tunnel requires dnsmasq for DNS resolution.")
		fmt.Println("(Router DNS typically only resolves local domains)")
		fmt.Println()

		splitResults := checks.RunSplitTunnelChecks()
		fmt.Print(checks.FormatResults(splitResults))

		if !checks.AllChecksPassed(splitResults) {
			PrintError("dnsmasq is required for split tunnel mode.")
			return "", fmt.Errorf("split tunnel prerequisites not met")
		}
	}

	return routingMode, nil
}

func reviewAndConfirm(config *types.RelayConfig) bool {
	PrintSubHeader("Step 6: Review Configuration")

	fmt.Println("\nConfiguration Summary:")
	fmt.Println()
	fmt.Println("Router:")
	fmt.Printf("  Public Key: %s...\n", config.Router.PublicKey[:20])
	fmt.Printf("  Endpoint: %s\n", config.Router.Endpoint)
	if config.Router.PresharedKey != "" {
		fmt.Println("  PresharedKey: (present)")
	}
	fmt.Println()
	fmt.Println("Relay Server:")
	fmt.Printf("  IPv4 Interface: %s (%s)\n", config.Relay.IPv4Interface, config.Relay.IPv4Address)
	routingModeDisplay := "Full tunnel (all traffic through VPN)"
	if config.Relay.RoutingMode == types.RoutingModeSplit {
		routingModeDisplay = "Split tunnel (only router LAN through VPN)"
	}
	fmt.Printf("  Routing Mode: %s\n", routingModeDisplay)
	fmt.Printf("  Client Interface: %s (%s, port %d)\n",
		config.Relay.ClientInterface.Name,
		config.Relay.ClientInterface.Address,
		config.Relay.ClientInterface.ListenPort)
	fmt.Printf("  Router Interface: %s (%s)\n",
		config.Relay.RouterInterface.Name,
		config.Relay.RouterInterface.Address)
	fmt.Println()
	fmt.Printf("Clients: %d configured\n", len(config.Clients))
	fmt.Println()

	fmt.Println("The following actions will be performed:")
	fmt.Println("  1. Write /etc/wireguard/wg0.conf (client interface)")
	fmt.Println("  2. Write /etc/wireguard/wg1.conf (router interface)")
	fmt.Println("  3. Enable IPv4 forwarding")
	fmt.Println("  4. Start WireGuard interfaces")
	fmt.Println("  5. Enable interfaces to start on boot")
	fmt.Println("  6. Write client configuration files")
	fmt.Println()

	return PromptConfirm("Apply this configuration?", false)
}

func applyConfiguration(config *types.RelayConfig) error {
	PrintSubHeader("Step 7: Applying Configuration")

	applyResult, err := wireguard.ApplyConfig(config)
	if err != nil {
		return fmt.Errorf("failed to apply configuration: %w", err)
	}

	// Display apply results
	for _, path := range applyResult.ConfigsWritten {
		fmt.Printf("Written: %s\n", path)
	}
	if applyResult.IPForwardEnabled {
		fmt.Println("Enabled IPv4 forwarding")
	}
	for _, iface := range applyResult.InterfacesUp {
		fmt.Printf("Started interface: %s\n", iface)
	}
	for _, iface := range applyResult.BootEnabled {
		fmt.Printf("Enabled %s to start on boot\n", iface)
	}
	for _, warn := range applyResult.Warnings {
		PrintWarning(warn)
	}

	// Write client configs
	homeDir, _ := os.UserHomeDir()
	clientOutputDir := filepath.Join(homeDir, types.ClientConfigsDir)
	if err := wireguard.WriteClientConfigs(config, clientOutputDir); err != nil {
		PrintWarning(fmt.Sprintf("Failed to write client configs: %v", err))
	} else {
		fmt.Printf("\nClient configurations written to: %s\n", clientOutputDir)
	}

	// Print summary
	wireguard.PrintSummary(config)

	PrintSuccess("WireGuard relay setup complete!")

	return nil
}

func runFritzBoxImportFlow() *wireguard.WgConfig {
	PrintSubHeader("Step 3: FritzBox Setup")

	clientIPv6, err := network.GenerateULA()
	if err != nil {
		PrintWarning(fmt.Sprintf("Failed to generate IPv6 ULA: %v", err))
		clientIPv6 = "fd00:0000:0001:0000:0000:0000:0000:0001/64"
	}

	ipv6Groups := network.FormatULAForFritzBox(clientIPv6)
	ipv6Display := strings.Join(ipv6Groups, ":")

	fmt.Println("Follow these steps to set up WireGuard on your FritzBox:")
	fmt.Println()
	fmt.Println("1. Go to: Internet > Freigaben > VPN (WireGuard)")
	fmt.Println("2. Click: Verbindung hinzufügen")
	fmt.Println("3. Select: Netzwerke koppeln")
	fmt.Println()
	fmt.Println("4. Answer the questions:")
	fmt.Println("   • Wurde diese Verbindung bereits erstellt? → Nein")
	fmt.Println("   • Gleichzeitig zu bestehender Verbindung? → Nein")
	fmt.Println("   • Einzelgerät oder Router? → WireGuard-fähiger Router")
	fmt.Println()
	fmt.Println("5. Enter these values:")
	fmt.Println("   • Name: wg-relay")
	fmt.Println("   • DNS-Domains: Vorauswahl \"fritz.box\" ist korrekt (nur FritzOS 8.2+)")
	fmt.Println("   • Entferntes IPv4-Netzwerk: 10.0.0.0")
	fmt.Println("   • Subnetzmaske: 255.255.0.0")
	fmt.Printf("   • Entfernte IPv6-Adresse: %s\n", ipv6Display)
	fmt.Println("   • Leave other options unchecked")
	fmt.Println()
	fmt.Println("6. Leave all options in \"Weitere Einstellungen der Verbindung\" unchecked")
	fmt.Println()
	fmt.Println("7. Click \"Fertigstellen\" and download the config file")
	fmt.Println()

	WaitForEnter("Press Enter when done...")

	fmt.Println()
	configContent := PromptMultiLine("Paste the FritzBox config file content:")

	if configContent == "" {
		PrintError("No config content provided")
		return nil
	}

	parsedConfig, err := wireguard.ParseWgConfigString(configContent)
	if err != nil {
		PrintError(fmt.Sprintf("Failed to parse config: %v", err))
		return nil
	}

	if parsedConfig.Peer.PublicKey == "" {
		PrintError("Config missing router public key")
		return nil
	}
	if parsedConfig.Peer.Endpoint == "" {
		PrintError("Config missing router endpoint")
		return nil
	}
	if parsedConfig.Interface.PrivateKey == "" {
		PrintError("Config missing private key")
		return nil
	}

	fmt.Println()
	fmt.Println("Parsed configuration:")
	fmt.Printf("  Router Public Key: %s...\n", parsedConfig.Peer.PublicKey[:20])
	fmt.Printf("  Router Endpoint: %s\n", parsedConfig.Peer.Endpoint)
	fmt.Printf("  Relay IPv4: %s\n", parsedConfig.GetIPv4Address())
	if parsedConfig.GetIPv6Address() != "" {
		fmt.Printf("  Relay IPv6: %s\n", parsedConfig.GetIPv6Address())
	}
	fmt.Printf("  Networks: %v\n", parsedConfig.GetIPv4AllowedIPs())
	if parsedConfig.Peer.PresharedKey != "" {
		fmt.Println("  PresharedKey: (present)")
	}
	fmt.Println()

	if !PromptConfirm("Use this configuration?", true) {
		return nil
	}

	return parsedConfig
}
