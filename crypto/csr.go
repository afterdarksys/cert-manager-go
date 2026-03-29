package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
)

// CSRRequest represents a certificate signing request configuration
type CSRRequest struct {
	CommonName         string
	Organization       string
	OrganizationalUnit string
	Country            string
	Province           string
	Locality           string
	EmailAddress       string
	DNSNames           []string
	IPAddresses        []string
	KeySize            int // 2048, 3072, or 4096
}

// GenerateCSR generates a new CSR and private key
func GenerateCSR(req CSRRequest) (csrPEM, keyPEM []byte, err error) {
	// Set default key size
	if req.KeySize == 0 {
		req.KeySize = 2048
	}

	// Validate key size
	if req.KeySize != 2048 && req.KeySize != 3072 && req.KeySize != 4096 {
		return nil, nil, fmt.Errorf("invalid key size: %d (must be 2048, 3072, or 4096)", req.KeySize)
	}

	// Generate private key
	privateKey, err := rsa.GenerateKey(rand.Reader, req.KeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	// Create CSR template
	template := x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         req.CommonName,
			Organization:       []string{req.Organization},
			OrganizationalUnit: []string{req.OrganizationalUnit},
			Country:            []string{req.Country},
			Province:           []string{req.Province},
			Locality:           []string{req.Locality},
		},
		DNSNames: req.DNSNames,
	}

	// Create CSR
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &template, privateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create CSR: %w", err)
	}

	// Encode CSR to PEM
	csrPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	})

	// Encode private key to PEM
	keyPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	return csrPEM, keyPEM, nil
}

// LoadCSR loads a CSR from a file
func LoadCSR(csrPath string) (*x509.CertificateRequest, error) {
	csrData, err := os.ReadFile(csrPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read CSR file: %w", err)
	}

	block, _ := pem.Decode(csrData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %w", err)
	}

	return csr, nil
}

// SaveCSR saves a CSR to a file
func SaveCSR(csrPath string, csrPEM []byte) error {
	return os.WriteFile(csrPath, csrPEM, 0644)
}

// SavePrivateKey saves a private key to a file
func SavePrivateKey(keyPath string, keyPEM []byte) error {
	return os.WriteFile(keyPath, keyPEM, 0600)
}
