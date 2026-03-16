package letsencrypt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"cert-monitor/providers"
	"golang.org/x/crypto/acme"
)

// Provider implements the providers.Provider interface for Let's Encrypt
type Provider struct {
	client         *acme.Client
	accountKey     crypto.Signer
	email          string
	directoryURL   string
	accountKeyPath string
}

// NewProvider creates a new Let's Encrypt provider
func NewProvider(email, directoryURL, accountKeyPath string) (*Provider, error) {
	p := &Provider{
		email:          email,
		directoryURL:   directoryURL,
		accountKeyPath: accountKeyPath,
	}

	// Load or create account key
	accountKey, err := p.loadOrCreateAccountKey()
	if err != nil {
		return nil, fmt.Errorf("failed to load/create account key: %w", err)
	}
	p.accountKey = accountKey

	// Create ACME client
	p.client = &acme.Client{
		Key:          accountKey,
		DirectoryURL: directoryURL,
	}

	return p, nil
}

// GetName returns the provider name
func (p *Provider) GetName() string {
	return "letsencrypt"
}

// IssueCertificate requests a new certificate from Let's Encrypt
func (p *Provider) IssueCertificate(req providers.CertificateRequest) (*providers.Certificate, error) {
	ctx := context.Background()

	// Register account if needed
	_, err := p.client.Register(ctx, &acme.Account{
		Contact: []string{"mailto:" + p.email},
	}, acme.AcceptTOS)
	if err != nil {
		if err != acme.ErrAccountAlreadyExists {
			return nil, fmt.Errorf("failed to register account: %w", err)
		}
		// Account already exists, get it
		_, err = p.client.GetReg(ctx, "")
		if err != nil {
			return nil, fmt.Errorf("failed to get existing account: %w", err)
		}
	}

	// Create authorization for each domain
	var identifiers []acme.AuthzID
	allDomains := append([]string{req.CommonName}, req.DNSNames...)
	for _, domain := range allDomains {
		identifiers = append(identifiers, acme.AuthzID{
			Type:  "dns",
			Value: domain,
		})
	}

	// Create order
	_, err = p.client.AuthorizeOrder(ctx, identifiers)
	if err != nil {
		return nil, fmt.Errorf("failed to create order: %w", err)
	}

	// For each authorization, fulfill the challenge
	// Note: This requires HTTP-01 or DNS-01 challenge implementation
	// For now, we'll return an error indicating manual intervention is needed
	return nil, fmt.Errorf("ACME challenge fulfillment not yet implemented - requires HTTP-01 or DNS-01 setup")
}

// GetCertificate retrieves a certificate (not supported by ACME directly)
func (p *Provider) GetCertificate(id string) (*providers.Certificate, error) {
	return nil, fmt.Errorf("GetCertificate not supported by Let's Encrypt provider - certificates are managed locally")
}

// ListCertificates lists certificates (not supported by ACME directly)
func (p *Provider) ListCertificates() ([]*providers.Certificate, error) {
	return nil, fmt.Errorf("ListCertificates not supported by Let's Encrypt provider - certificates are managed locally")
}

// RevokeCertificate revokes a certificate
func (p *Provider) RevokeCertificate(certPEM string, reason string) error {
	ctx := context.Background()

	// Parse certificate
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return fmt.Errorf("failed to decode PEM certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Revoke
	if err := p.client.RevokeCert(ctx, nil, cert.Raw, acme.CRLReasonUnspecified); err != nil {
		return fmt.Errorf("failed to revoke certificate: %w", err)
	}

	return nil
}

// RenewCertificate renews a certificate (same as issuing a new one)
func (p *Provider) RenewCertificate(id string) (*providers.Certificate, error) {
	return nil, fmt.Errorf("RenewCertificate requires full certificate request - use IssueCertificate instead")
}

// ValidateConfig checks if the provider is properly configured
func (p *Provider) ValidateConfig() error {
	if p.email == "" {
		return fmt.Errorf("email is required for Let's Encrypt")
	}
	if p.directoryURL == "" {
		return fmt.Errorf("directory URL is required")
	}
	if p.accountKey == nil {
		return fmt.Errorf("account key not loaded")
	}
	return nil
}

// loadOrCreateAccountKey loads an existing account key or creates a new one
func (p *Provider) loadOrCreateAccountKey() (crypto.Signer, error) {
	// Try to load existing key
	if _, err := os.Stat(p.accountKeyPath); err == nil {
		keyData, err := os.ReadFile(p.accountKeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read account key: %w", err)
		}

		block, _ := pem.Decode(keyData)
		if block == nil {
			return nil, fmt.Errorf("failed to decode PEM key")
		}

		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse EC private key: %w", err)
		}

		return key, nil
	}

	// Create new key
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}

	// Save key
	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal key: %w", err)
	}

	pemBlock := &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	}

	if err := os.WriteFile(p.accountKeyPath, pem.EncodeToMemory(pemBlock), 0600); err != nil {
		return nil, fmt.Errorf("failed to write account key: %w", err)
	}

	return key, nil
}
