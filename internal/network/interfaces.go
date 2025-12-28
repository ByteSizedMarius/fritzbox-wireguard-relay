package network

import (
	"crypto/rand"
	"fmt"
	"net"
	"strings"
)

type InterfaceInfo struct {
	Name        string
	IPv4Addrs   []string
	IPv6Addrs   []string
	IsLoopback  bool
	IsUp        bool
	IsWireGuard bool
}

func GetInterfaces() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to list interfaces: %w", err)
	}

	var result []InterfaceInfo
	for _, iface := range ifaces {
		info := InterfaceInfo{
			Name:        iface.Name,
			IsLoopback:  iface.Flags&net.FlagLoopback != 0,
			IsUp:        iface.Flags&net.FlagUp != 0,
			IsWireGuard: strings.HasPrefix(iface.Name, "wg"),
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}

			ip := ipNet.IP
			if ip.To4() != nil {
				info.IPv4Addrs = append(info.IPv4Addrs, ipNet.String())
			} else {
				info.IPv6Addrs = append(info.IPv6Addrs, ipNet.String())
			}
		}

		result = append(result, info)
	}

	return result, nil
}

func GetInterfacesWithIPv4() ([]InterfaceInfo, error) {
	ifaces, err := GetInterfaces()
	if err != nil {
		return nil, err
	}

	var result []InterfaceInfo
	for _, iface := range ifaces {
		if len(iface.IPv4Addrs) > 0 && !iface.IsLoopback && iface.IsUp {
			result = append(result, iface)
		}
	}

	return result, nil
}

func StripCIDR(input string) string {
	if idx := strings.Index(input, "/"); idx != -1 {
		return input[:idx]
	}
	return input
}

// SubnetFromCIDR extracts network address (e.g., "10.0.2.1/24" -> "10.0.2.0/24")
func SubnetFromCIDR(cidr string) string {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return ""
	}
	return ipNet.String()
}

func NextIP(ip net.IP) net.IP {
	next := make(net.IP, len(ip))
	copy(next, ip)

	for i := len(next) - 1; i >= 0; i-- {
		next[i]++
		if next[i] != 0 {
			break
		}
	}

	return next
}

func PrintInterfaces(ifaces []InterfaceInfo) {
	fmt.Println("\n=== Network Interfaces ===")
	for _, iface := range ifaces {
		if iface.IsLoopback {
			continue
		}

		status := "down"
		if iface.IsUp {
			status = "up"
		}

		fmt.Printf("%s (%s):\n", iface.Name, status)
		for _, addr := range iface.IPv4Addrs {
			fmt.Printf("  IPv4: %s\n", addr)
		}
		for _, addr := range iface.IPv6Addrs {
			fmt.Printf("  IPv6: %s\n", addr)
		}
		fmt.Println()
	}
}

// GenerateULA generates a random IPv6 ULA in format "fdXX:XXXX:XXXX::1/64"
func GenerateULA() (string, error) {
	// ULA format: fd + 40-bit random global ID + 16-bit subnet ID + 64-bit interface ID
	// For simplicity, we generate fd + 5 random bytes for the /48 prefix, then use ::1
	bytes := make([]byte, 5)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	// Format as fdXX:XXXX:XXXX::1/64
	ula := fmt.Sprintf("fd%02x:%02x%02x:%02x%02x::1/64",
		bytes[0], bytes[1], bytes[2], bytes[3], bytes[4])

	return ula, nil
}

// FormatULAForFritzBox expands :: notation for FritzBox's 8-field IPv6 input form
func FormatULAForFritzBox(ula string) []string {
	// Strip /64 suffix if present
	addr := strings.Split(ula, "/")[0]

	// Expand :: notation to full address
	ip := net.ParseIP(addr)
	if ip == nil {
		return nil
	}

	// Convert to 16-byte representation
	ip = ip.To16()
	if ip == nil {
		return nil
	}

	// Format as 8 groups of 4 hex digits
	groups := make([]string, 8)
	for i := 0; i < 8; i++ {
		groups[i] = fmt.Sprintf("%02x%02x", ip[i*2], ip[i*2+1])
	}

	return groups
}
