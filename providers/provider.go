package providers

import (
	"crypto/x509"
	"time"
)

// CertificateRequest represents a request to issue a new certificate
type CertificateRequest struct {
	CommonName       string
	DNSNames         []string
	Organization     string
	OrganizationUnit string
	Country          string
	State            string
	Locality         string
	ValidityDays     int
}

// Certificate represents a certificate managed by a provider
type Certificate struct {
	ID           string
	CommonName   string
	DNSNames     []string
	Issuer       string
	SerialNumber string
	NotBefore    time.Time
	NotAfter     time.Time
	Status       string // pending, issued, revoked, expired
	CertPEM      string
	PrivateKey   string
	Chain        []string
}

// Provider defines the interface for certificate management providers
type Provider interface {
	// GetName returns the provider name (e.g., "letsencrypt", "digicert", "sectigo")
	GetName() string

	// IssueCertificate requests a new certificate
	IssueCertificate(req CertificateRequest) (*Certificate, error)

	// GetCertificate retrieves an existing certificate by ID
	GetCertificate(id string) (*Certificate, error)

	// ListCertificates lists all certificates managed by this provider
	ListCertificates() ([]*Certificate, error)

	// RevokeCertificate revokes a certificate
	RevokeCertificate(id string, reason string) error

	// RenewCertificate renews an existing certificate
	RenewCertificate(id string) (*Certificate, error)

	// ValidateConfig checks if the provider is properly configured
	ValidateConfig() error
}

// ParseCertificatePEM parses a PEM-encoded certificate
func ParseCertificatePEM(pemData string) (*x509.Certificate, error) {
	// Implementation will be added
	return nil, nil
}
