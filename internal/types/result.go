package types

type ApplyResult struct {
	ConfigsWritten   []string
	InterfacesUp     []string
	BootEnabled      []string
	IPForwardEnabled bool
	Warnings         []string
}

type DnsmasqResult struct {
	ConfigPath string
	Enabled    bool
	Restarted  bool
	Warnings   []string
}

type CheckResult struct {
	Name    string
	Passed  bool
	Message string
}
