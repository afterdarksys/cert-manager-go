package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config holds the configuration for the certificate monitor
type Config struct {
	DefaultProvider string               `json:"default_provider"`
	LetsEncrypt     LetsEncryptConfig    `json:"letsencrypt"`
	DigiCert        DigiCertConfig       `json:"digicert"`
	Sectigo         SectigoConfig        `json:"sectigo"`
}

// LetsEncryptConfig holds Let's Encrypt specific configuration
type LetsEncryptConfig struct {
	Email           string `json:"email"`
	DirectoryURL    string `json:"directory_url"`    // Default: https://acme-v02.api.letsencrypt.org/directory
	AccountKeyPath  string `json:"account_key_path"` // Path to store account key
	UseStaging      bool   `json:"use_staging"`      // Use staging environment for testing
}

// DigiCertConfig holds DigiCert API configuration
type DigiCertConfig struct {
	APIKey       string `json:"api_key"`
	BaseURL      string `json:"base_url"` // Default: https://www.digicert.com/services/v2
	Organization string `json:"organization"`
}

// SectigoConfig holds Sectigo Certificate Manager configuration
type SectigoConfig struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	CustomerURI  string `json:"customer_uri"` // Customer URI from Sectigo
	BaseURL      string `json:"base_url"`     // Default: https://cert-manager.com/api
	OrgID        int    `json:"org_id"`       // Organization ID
}

// LoadConfig loads configuration from a JSON file
func LoadConfig(filename string) (*Config, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	// Set defaults
	if config.DefaultProvider == "" {
		config.DefaultProvider = "letsencrypt"
	}

	if config.LetsEncrypt.DirectoryURL == "" {
		if config.LetsEncrypt.UseStaging {
			config.LetsEncrypt.DirectoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
		} else {
			config.LetsEncrypt.DirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"
		}
	}

	if config.DigiCert.BaseURL == "" {
		config.DigiCert.BaseURL = "https://www.digicert.com/services/v2"
	}

	if config.Sectigo.BaseURL == "" {
		config.Sectigo.BaseURL = "https://cert-manager.com/api"
	}

	return &config, nil
}

// CreateExampleConfig creates an example configuration file
func CreateExampleConfig(filename string) error {
	config := Config{
		DefaultProvider: "letsencrypt",
		LetsEncrypt: LetsEncryptConfig{
			Email:          "your-email@example.com",
			AccountKeyPath: "./letsencrypt-account.key",
			UseStaging:     false,
		},
		DigiCert: DigiCertConfig{
			APIKey:       "your-digicert-api-key",
			Organization: "Your Organization",
		},
		Sectigo: SectigoConfig{
			Username:    "your-sectigo-username",
			Password:    "your-sectigo-password",
			CustomerURI: "your-customer-uri",
			OrgID:       0,
		},
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(filename, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}
