package wireguard

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"text/template"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
)


const dnsmasqConfigTemplate = `# wg-relay split DNS configuration
# Forward fritz.box and unqualified names to router
server=/fritz.box/{{ .RouterIP }}
server=//{{ .RouterIP }}

# Public DNS for everything else (Quad9)
server={{ .DNSPrimary }}
server={{ .DNSSecondary }}

# Listen only on WireGuard interface
interface={{ .WGInterface }}
bind-dynamic

# Don't use system resolv.conf
no-resolv
`

type DnsmasqConfig struct {
	RouterIP     string
	WGInterface  string
	DNSPrimary   string
	DNSSecondary string
}

func GenerateDnsmasqConfig(routerIP, wgInterface string, publicDNS []string) (string, error) {
	tmpl, err := template.New("dnsmasq").Parse(dnsmasqConfigTemplate)
	if err != nil {
		return "", fmt.Errorf("failed to parse dnsmasq template: %w", err)
	}

	primary := types.DefaultDNSPrimary
	secondary := types.DefaultDNSSecondary
	if len(publicDNS) >= 1 {
		primary = publicDNS[0]
	}
	if len(publicDNS) >= 2 {
		secondary = publicDNS[1]
	}

	data := DnsmasqConfig{
		RouterIP:     routerIP,
		WGInterface:  wgInterface,
		DNSPrimary:   primary,
		DNSSecondary: secondary,
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("failed to execute dnsmasq template: %w", err)
	}

	return buf.String(), nil
}

func WriteDnsmasqConfig(routerIP, wgInterface string, publicDNS []string) error {
	config, err := GenerateDnsmasqConfig(routerIP, wgInterface, publicDNS)
	if err != nil {
		return err
	}

	if err := os.WriteFile(types.DnsmasqConfigPath, []byte(config), 0644); err != nil {
		return fmt.Errorf("failed to write dnsmasq config: %w", err)
	}

	return nil
}

func RestartDnsmasq() error {
	cmd := exec.Command("systemctl", "restart", "dnsmasq")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to restart dnsmasq: %w", err)
	}
	return nil
}

func EnableDnsmasq() error {
	cmd := exec.Command("systemctl", "enable", "dnsmasq")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to enable dnsmasq: %w", err)
	}
	return nil
}

func SetupDnsmasq(routerIP, wgInterface string, publicDNS []string) (*types.DnsmasqResult, error) {
	result := &types.DnsmasqResult{}

	if err := WriteDnsmasqConfig(routerIP, wgInterface, publicDNS); err != nil {
		return nil, err
	}
	result.ConfigPath = types.DnsmasqConfigPath

	if err := EnableDnsmasq(); err != nil {
		result.Warnings = append(result.Warnings, fmt.Sprintf("failed to enable dnsmasq on boot: %v", err))
	} else {
		result.Enabled = true
	}

	if err := RestartDnsmasq(); err != nil {
		return nil, err
	}
	result.Restarted = true

	return result, nil
}
