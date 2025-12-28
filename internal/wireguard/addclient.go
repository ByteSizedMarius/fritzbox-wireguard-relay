package wireguard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/network"
	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
)

type AddClientResult struct {
	Client       types.ClientConfig
	ClientConfig string
}

// AddClient adds a new client to the relay. Client names are not validated/sanitized
func AddClient(clientName string, dnsServers []string, endpoint string) (*AddClientResult, error) {
	// Parse existing wg0.conf
	wg0, err := ParseWg0ConfigFile(types.Wg0ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse wg0.conf (is relay configured?): %w", err)
	}

	if len(wg0.Interface.Address) == 0 {
		return nil, fmt.Errorf("wg0.conf has no interface address configured")
	}

	// Determine relay endpoint early - before making any changes
	relayEndpoint := endpoint
	if relayEndpoint == "" {
		relayEndpoint = getRelayEndpoint()
		if relayEndpoint == "" {
			return nil, fmt.Errorf("no existing client configs found to derive endpoint from; use --endpoint")
		}
	}

	// Get relay's public key from private key
	relayPublicKey, err := DerivePublicKey(wg0.Interface.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to derive relay public key: %w", err)
	}

	// Calculate next available client IP
	usedIPs := wg0.GetUsedClientIPs()
	relayAddr := wg0.Interface.Address[0]
	nextIP, err := network.NextAvailableIP(relayAddr, usedIPs)
	if err != nil {
		return nil, fmt.Errorf("failed to allocate IP: %w", err)
	}
	clientAddr := nextIP + "/32"

	// If no DNS provided, try to get from existing client configs
	if len(dnsServers) == 0 {
		dnsServers = getDefaultDNS()
	}

	// Generate client keys
	keyPair, err := GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate client keys: %w", err)
	}

	psk, err := GeneratePreSharedKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate preshared key: %w", err)
	}

	// Create client config
	client := types.ClientConfig{
		Name:         clientName,
		PrivateKey:   keyPair.PrivateKey,
		PublicKey:    keyPair.PublicKey,
		Address:      clientAddr,
		PresharedKey: psk,
		DNS:          dnsServers,
	}

	// Append new peer to wg0.conf
	if err := appendPeerToWg0(types.Wg0ConfigPath, &client); err != nil {
		return nil, fmt.Errorf("failed to update wg0.conf: %w", err)
	}

	if err = SyncInterface("wg0"); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: sync failed, run 'wg-quick down wg0 && wg-quick up wg0' to activate: %v\n", err)
	}

	// Determine AllowedIPs and DNS based on routing mode from wg0.conf
	allowedIPs := getClientAllowedIPs(wg0.Interface.RoutingMode, wg0.Interface.Address)

	// For split tunnel, override DNS to use relay's dnsmasq
	if wg0.Interface.RoutingMode == types.RoutingModeSplit {
		relayIP := wg0.Interface.Address[0]
		if idx := strings.Index(relayIP, "/"); idx != -1 {
			relayIP = relayIP[:idx]
		}
		client.DNS = []string{relayIP}
	}

	clientConfig, err := GenerateClientConfig(&client, relayPublicKey, relayEndpoint, allowedIPs)
	if err != nil {
		return nil, fmt.Errorf("failed to generate client config: %w", err)
	}

	return &AddClientResult{
		Client:       client,
		ClientConfig: clientConfig,
	}, nil
}

func appendPeerToWg0(configPath string, client *types.ClientConfig) error {
	f, err := os.OpenFile(configPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}

	peerSection := fmt.Sprintf(`
[Peer]
# %s
PublicKey = %s
PresharedKey = %s
AllowedIPs = %s
`, client.Name, client.PublicKey, client.PresharedKey, client.Address)

	_, err = f.WriteString(peerSection)
	if closeErr := f.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	return err
}

// scanClientConfigs iterates over saved client configs and returns the first
// non-empty result from the callback function.
func scanClientConfigs(fn func(*WgConfig) string) string {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return ""
	}

	configsDir := filepath.Join(homeDir, types.ClientConfigsDir)
	entries, err := os.ReadDir(configsDir)
	if err != nil {
		return ""
	}

	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".conf") {
			config, err := ParseWgConfigFile(filepath.Join(configsDir, entry.Name()))
			if err == nil {
				if result := fn(config); result != "" {
					return result
				}
			}
		}
	}
	return ""
}

func getDefaultDNS() []string {
	dns := scanClientConfigs(func(c *WgConfig) string {
		if len(c.Interface.DNS) > 0 {
			return strings.Join(c.Interface.DNS, ",")
		}
		return ""
	})
	if dns != "" {
		return strings.Split(dns, ",")
	}
	return []string{types.DefaultDNSPrimary, types.DefaultDNSSecondary}
}

func getClientAllowedIPs(routingMode string, wg0Addresses []string) string {
	relayIP := ""
	if len(wg0Addresses) > 0 {
		relayIP = network.StripCIDR(wg0Addresses[0])
	}

	if routingMode == types.RoutingModeSplit {
		wg1, err := ParseWgConfigFile(types.Wg1ConfigPath)
		if err == nil && len(wg1.Peer.AllowedIPs) > 0 {
			return ComputeClientAllowedIPs(routingMode, wg1.Peer.AllowedIPs, relayIP)
		}
		fmt.Fprintf(os.Stderr, "Warning: could not read wg1.conf for split tunnel IPs, using full tunnel\n")
	}
	return ComputeClientAllowedIPs(types.RoutingModeFullTunnel, nil, relayIP)
}

func getRelayEndpoint() string {
	return scanClientConfigs(func(c *WgConfig) string {
		return c.Peer.Endpoint
	})
}
