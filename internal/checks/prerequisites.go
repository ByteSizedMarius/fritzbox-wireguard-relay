package checks

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
)

func RunAllChecks() []types.CheckResult {
	var results []types.CheckResult

	results = append(results, CheckRoot())
	results = append(results, CheckWireGuardTools())
	results = append(results, CheckWireGuardModule())
	results = append(results, CheckIptables())
	results = append(results, IPForwardingStatus())

	return results
}

func AllChecksPassed(results []types.CheckResult) bool {
	for _, r := range results {
		if !r.Passed {
			return false
		}
	}
	return true
}

// FormatResults formats check results as a string for display
func FormatResults(results []types.CheckResult) string {
	var sb strings.Builder
	sb.WriteString("\n=== Prerequisite Checks ===\n\n")
	for _, r := range results {
		status := "PASS"
		if !r.Passed {
			status = "FAIL"
		}
		sb.WriteString(fmt.Sprintf("[%s] %s\n", status, r.Name))
		if r.Message != "" {
			sb.WriteString(fmt.Sprintf("       %s\n", r.Message))
		}
	}
	sb.WriteString("\n")
	return sb.String()
}

func CheckRoot() types.CheckResult {
	result := types.CheckResult{Name: "Running as root"}

	if os.Geteuid() != 0 {
		result.Passed = false
		result.Message = "This tool must be run as root (sudo)"
		return result
	}

	result.Passed = true
	result.Message = "Running with root privileges"
	return result
}

// CheckWireGuardTools verifies wg and wg-quick are installed
func CheckWireGuardTools() types.CheckResult {
	result := types.CheckResult{Name: "WireGuard tools installed"}

	// Check for wg command
	wgPath, err := exec.LookPath("wg")
	if err != nil {
		result.Passed = false
		result.Message = "wg command not found. Install wireguard-tools."
		return result
	}

	// Check for wg-quick command
	wgQuickPath, err := exec.LookPath("wg-quick")
	if err != nil {
		result.Passed = false
		result.Message = "wg-quick command not found. Install wireguard-tools."
		return result
	}

	result.Passed = true
	result.Message = fmt.Sprintf("Found wg at %s, wg-quick at %s", wgPath, wgQuickPath)
	return result
}

// CheckWireGuardModule verifies the WireGuard kernel module is available
func CheckWireGuardModule() types.CheckResult {
	result := types.CheckResult{Name: "WireGuard kernel support"}

	// Try to check if wireguard module is loaded or built-in
	// First check /sys/module/wireguard
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		result.Passed = true
		result.Message = "WireGuard kernel module loaded"
		return result
	}

	// Check if it's built into the kernel (Linux 5.6+)
	unameCmd := exec.Command("uname", "-r")
	output, err := unameCmd.Output()
	if err == nil {
		version := strings.TrimSpace(string(output))
		// Check if version is 5.6 or higher (WireGuard built-in)
		if isKernel56OrHigher(version) {
			result.Passed = true
			result.Message = fmt.Sprintf("Kernel %s has built-in WireGuard support", version)
			return result
		}
	}

	// Try to load the module
	modprobeCmd := exec.Command("modprobe", "wireguard")
	if err := modprobeCmd.Run(); err == nil {
		result.Passed = true
		result.Message = "WireGuard kernel module loaded successfully"
		return result
	}

	result.Passed = false
	result.Message = "WireGuard kernel module not available. Ensure your kernel supports WireGuard."
	return result
}

// CheckIptables verifies iptables is installed
func CheckIptables() types.CheckResult {
	result := types.CheckResult{Name: "iptables installed"}

	iptablesPath, err := exec.LookPath("iptables")
	if err != nil {
		result.Passed = false
		result.Message = "iptables not found. Install with: apt install iptables"
		return result
	}

	result.Passed = true
	result.Message = fmt.Sprintf("Found at %s", iptablesPath)
	return result
}

// IPForwardingStatus reports current IP forwarding state (informational, always passes)
func IPForwardingStatus() types.CheckResult {
	result := types.CheckResult{Name: "IP forwarding status"}

	// Read IPv4 forwarding status
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		result.Passed = false
		result.Message = "Could not check IP forwarding status"
		return result
	}

	enabled := strings.TrimSpace(string(data)) == "1"
	if enabled {
		result.Passed = true
		result.Message = "IPv4 forwarding is enabled"
	} else {
		result.Passed = true // Not a hard failure, we can enable it
		result.Message = "IPv4 forwarding is disabled (will be enabled during setup)"
	}

	return result
}

// CheckDnsmasq verifies dnsmasq is installed (required for split tunnel mode)
func CheckDnsmasq() types.CheckResult {
	result := types.CheckResult{Name: "dnsmasq installed"}

	dnsmasqPath, err := exec.LookPath("dnsmasq")
	if err != nil {
		result.Passed = false
		result.Message = "dnsmasq not found. Install with: apt install dnsmasq"
		return result
	}

	result.Passed = true
	result.Message = fmt.Sprintf("Found at %s", dnsmasqPath)
	return result
}

// RunSplitTunnelChecks runs additional checks required for split tunnel mode
func RunSplitTunnelChecks() []types.CheckResult {
	var results []types.CheckResult
	results = append(results, CheckDnsmasq())
	return results
}

// isKernel56OrHigher checks if the kernel version is 5.6 or higher
func isKernel56OrHigher(version string) bool {
	// Parse version like "5.15.0-91-generic"
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return false
	}

	var major, minor int
	fmt.Sscanf(parts[0], "%d", &major)
	fmt.Sscanf(parts[1], "%d", &minor)

	if major > 5 {
		return true
	}
	if major == 5 && minor >= 6 {
		return true
	}
	return false
}
