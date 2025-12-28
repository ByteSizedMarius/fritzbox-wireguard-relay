package network

import (
	"fmt"
	"net"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
)

// NextAvailableIP finds next available IPv4 in a /24 subnet.
// relayAddr: CIDR notation (e.g., "10.0.1.1/24"), usedIPs: without CIDR suffix.
func NextAvailableIP(relayAddr string, usedIPs []string) (string, error) {
	ip, ipNet, err := net.ParseCIDR(relayAddr)
	if err != nil {
		return "", fmt.Errorf("invalid relay address: %w", err)
	}

	ip4 := ip.To4()
	if ip4 == nil {
		return "", fmt.Errorf("only IPv4 addresses supported")
	}

	ones, _ := ipNet.Mask.Size()
	if ones != types.ClientSubnetMask {
		return "", fmt.Errorf("only /%d subnets supported, got /%d", types.ClientSubnetMask, ones)
	}

	// Build set of used IPs for O(1) lookup
	used := make(map[string]bool)
	for _, u := range usedIPs {
		used[u] = true
	}
	used[ip4.String()] = true

	// For /24: start at .2 since .1 is relay, exclude .0 (network) and .255 (broadcast)
	networkIP := ipNet.IP.To4()
	candidate := make(net.IP, 4)
	copy(candidate, networkIP)

	for i := 2; i <= 254; i++ {
		candidate[3] = byte(i)
		if !used[candidate.String()] {
			return candidate.String(), nil
		}
	}

	return "", fmt.Errorf("no available IPs in subnet (all 253 addresses used)")
}

