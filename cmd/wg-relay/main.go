package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/wireguard"
	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/wizard"
)

const version = "1.0.0"

func main() {
	// Define subcommand flag sets
	setupCmd := flag.NewFlagSet("setup", flag.ExitOnError)
	setupPublicDNS := setupCmd.String("public-dns", "", "Comma-separated public DNS servers for split tunnel (default: Quad9)")

	addClientCmd := flag.NewFlagSet("add-client", flag.ExitOnError)
	clientName := addClientCmd.String("name", "", "Client name (required)")
	clientDNS := addClientCmd.String("dns", "", "Comma-separated DNS servers")
	clientEndpoint := addClientCmd.String("endpoint", "", "Relay endpoint (required if no existing clients)")

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "setup":
		setupCmd.Parse(os.Args[2:])
		var publicDNS []string
		if *setupPublicDNS != "" {
			for _, d := range strings.Split(*setupPublicDNS, ",") {
				publicDNS = append(publicDNS, strings.TrimSpace(d))
			}
		}
		if err := wizard.RunSetupWizard(publicDNS); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

	case "add-client":
		addClientCmd.Parse(os.Args[2:])
		if *clientName == "" {
			fmt.Fprintf(os.Stderr, "Error: --name is required\n\n")
			addClientCmd.Usage()
			os.Exit(1)
		}

		var dns []string
		if *clientDNS != "" {
			for _, d := range strings.Split(*clientDNS, ",") {
				dns = append(dns, strings.TrimSpace(d))
			}
		}

		result, err := wireguard.AddClient(*clientName, dns, *clientEndpoint)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		fmt.Println(result.ClientConfig)

	case "version", "-v", "--version":
		fmt.Printf("wg-relay version %s\n", version)

	case "help", "-h", "--help":
		printUsage()

	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", command)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`wg-relay - FritzBox WireGuard Relay Setup Tool

A tool to set up a WireGuard relay server that bridges IPv4 clients
to a FritzBox router's IPv6-only WireGuard server.

USAGE:
    wg-relay <command> [options]

COMMANDS:
    setup       Run the interactive setup wizard
    add-client  Add a new client to an existing relay
    version     Show version information
    help        Show this help message

SETUP OPTIONS:
    -public-dns <ip,ip>    Two public DNS servers for split tunnel (default: Quad9)

ADD-CLIENT OPTIONS:
    -name <name>         Client name (required)
    -endpoint <ip:port>  Relay endpoint (required if no existing clients)
    -dns <servers>       Comma-separated DNS servers (optional)

EXAMPLES:
    sudo wg-relay setup                       Run the setup wizard
    sudo wg-relay add-client -name "Phone"    Add a new client
    sudo wg-relay add-client -name "Laptop" -dns "9.9.9.11,149.112.112.11"

For more information, visit: https://github.com/ByteSizedMarius/fritzbox-wireguard-relay`)
}
