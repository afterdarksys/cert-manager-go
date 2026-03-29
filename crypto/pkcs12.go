package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"software.sslmate.com/src/go-pkcs12"
)

// PKCS12Config represents PKCS12 export configuration
type PKCS12Config struct {
	CertPath     string
	KeyPath      string
	ChainPath    string
	Password     string
	FriendlyName string
}

// ExportPKCS12 exports a certificate and private key to PKCS12 format
func ExportPKCS12(config PKCS12Config) ([]byte, error) {
	// Load certificate
	certData, err := os.ReadFile(config.CertPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate: %w", err)
	}

	block, _ := pem.Decode(certData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Load private key
	keyData, err := os.ReadFile(config.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key: %w", err)
	}

	keyBlock, _ := pem.Decode(keyData)
	if keyBlock == nil {
		return nil, fmt.Errorf("failed to decode private key PEM")
	}

	var privateKey interface{}
	switch keyBlock.Type {
	case "RSA PRIVATE KEY":
		privateKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		privateKey, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	default:
		return nil, fmt.Errorf("unsupported private key type: %s", keyBlock.Type)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	// Load chain certificates (optional)
	var caCerts []*x509.Certificate
	if config.ChainPath != "" {
		chainData, err := os.ReadFile(config.ChainPath)
		if err == nil {
			// Parse all certificates in the chain
			for {
				block, rest := pem.Decode(chainData)
				if block == nil {
					break
				}

				if block.Type == "CERTIFICATE" {
					caCert, err := x509.ParseCertificate(block.Bytes)
					if err == nil {
						caCerts = append(caCerts, caCert)
					}
				}

				chainData = rest
			}
		}
	}

	// Create PKCS12 data
	pfxData, err := pkcs12.Encode(rand.Reader, privateKey, cert, caCerts, config.Password)
	if err != nil {
		return nil, fmt.Errorf("failed to encode PKCS12: %w", err)
	}

	return pfxData, nil
}

// SavePKCS12 saves PKCS12 data to a file
func SavePKCS12(p12Path string, p12Data []byte) error {
	return os.WriteFile(p12Path, p12Data, 0600)
}

// ImportPKCS12 imports a PKCS12 file and extracts certificate and key
func ImportPKCS12(p12Path, password string) (cert *x509.Certificate, key *rsa.PrivateKey, caCerts []*x509.Certificate, err error) {
	p12Data, err := os.ReadFile(p12Path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read PKCS12 file: %w", err)
	}

	privateKey, certificate, caCertificates, err := pkcs12.DecodeChain(p12Data, password)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to decode PKCS12: %w", err)
	}

	rsaKey, ok := privateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, nil, fmt.Errorf("private key is not RSA")
	}

	return certificate, rsaKey, caCertificates, nil
}
