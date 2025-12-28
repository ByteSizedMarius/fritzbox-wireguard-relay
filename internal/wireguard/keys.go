package wireguard

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"

	"github.com/ByteSizedMarius/fritzbox-wireguard-relay/internal/types"
)

// GenerateKeyPair generates a new WireGuard private/public key pair
func GenerateKeyPair() (*types.KeyPair, error) {
	// Generate private key using wg genkey
	genKeyCmd := exec.Command("wg", "genkey")
	var privKeyBuf bytes.Buffer
	genKeyCmd.Stdout = &privKeyBuf
	if err := genKeyCmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	privateKey := strings.TrimSpace(privKeyBuf.String())

	// Generate public key from private key using wg pubkey
	pubKeyCmd := exec.Command("wg", "pubkey")
	pubKeyCmd.Stdin = strings.NewReader(privateKey)
	var pubKeyBuf bytes.Buffer
	pubKeyCmd.Stdout = &pubKeyBuf
	if err := pubKeyCmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to generate public key: %w", err)
	}

	publicKey := strings.TrimSpace(pubKeyBuf.String())

	return &types.KeyPair{
		PrivateKey: privateKey,
		PublicKey:  publicKey,
	}, nil
}

// DerivePublicKey derives a public key from a private key
func DerivePublicKey(privateKey string) (string, error) {
	cmd := exec.Command("wg", "pubkey")
	cmd.Stdin = strings.NewReader(privateKey)
	var pubKeyBuf bytes.Buffer
	cmd.Stdout = &pubKeyBuf
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("failed to derive public key: %w", err)
	}

	return strings.TrimSpace(pubKeyBuf.String()), nil
}

// GeneratePreSharedKey generates a pre-shared key for additional security
func GeneratePreSharedKey() (string, error) {
	cmd := exec.Command("wg", "genpsk")
	var output bytes.Buffer
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("failed to generate pre-shared key: %w", err)
	}

	return strings.TrimSpace(output.String()), nil
}
