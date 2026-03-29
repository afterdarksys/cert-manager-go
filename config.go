package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds the configuration for the certificate monitor
type Config struct {
	DefaultProvider string               `json:"default_provider" yaml:"default_provider"`
	DatabasePath    string               `json:"database_path" yaml:"database_path"`
	LetsEncrypt     LetsEncryptConfig    `json:"letsencrypt" yaml:"letsencrypt"`
	DigiCert        DigiCertConfig       `json:"digicert" yaml:"digicert"`
	Sectigo         SectigoConfig        `json:"sectigo" yaml:"sectigo"`
	HighValueCerts  []HighValueCertDef   `json:"high_value_certs" yaml:"high_value_certs"`
	Deployments     []DeploymentDef      `json:"deployments" yaml:"deployments"`
}

// HighValueCertDef defines a high-priority certificate
type HighValueCertDef struct {
	Name            string   `json:"name" yaml:"name"`
	CommonName      string   `json:"common_name" yaml:"common_name"`
	SANs            []string `json:"sans" yaml:"sans"`
	Provider        string   `json:"provider" yaml:"provider"`
	DeploymentName  string   `json:"deployment" yaml:"deployment"`
	AutoRenew       bool     `json:"auto_renew" yaml:"auto_renew"`
	RenewDaysBefore int      `json:"renew_days_before" yaml:"renew_days_before"`
	AlertEmail      string   `json:"alert_email" yaml:"alert_email"`
	Priority        int      `json:"priority" yaml:"priority"`
	Tags            []string `json:"tags" yaml:"tags"`
}

// DeploymentDef defines a deployment configuration
type DeploymentDef struct {
	Name             string            `json:"name" yaml:"name"`
	Platform         string            `json:"platform" yaml:"platform"`
	CertPath         string            `json:"cert_path" yaml:"cert_path"`
	KeyPath          string            `json:"key_path" yaml:"key_path"`
	ChainPath        string            `json:"chain_path" yaml:"chain_path"`
	RestartCommand   string            `json:"restart_command" yaml:"restart_command"`
	PreDeployScript  string            `json:"pre_deploy_script" yaml:"pre_deploy_script"`
	PostDeployScript string            `json:"post_deploy_script" yaml:"post_deploy_script"`
	PlatformConfig   map[string]string `json:"platform_config" yaml:"platform_config"`
	Enabled          bool              `json:"enabled" yaml:"enabled"`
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

// LoadConfig loads configuration from a JSON or YAML file
func LoadConfig(filename string) (*Config, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config Config
	ext := strings.ToLower(filepath.Ext(filename))

	// Parse based on file extension
	if ext == ".yaml" || ext == ".yml" {
		if err := yaml.Unmarshal(data, &config); err != nil {
			return nil, fmt.Errorf("failed to parse YAML config file: %w", err)
		}
	} else {
		if err := json.Unmarshal(data, &config); err != nil {
			return nil, fmt.Errorf("failed to parse JSON config file: %w", err)
		}
	}

	// Set defaults
	if config.DefaultProvider == "" {
		config.DefaultProvider = "letsencrypt"
	}

	if config.DatabasePath == "" {
		config.DatabasePath = "./cert-monitor.db"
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
		DatabasePath:    "./cert-monitor.db",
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
		HighValueCerts: []HighValueCertDef{
			{
				Name:            "production-api",
				CommonName:      "api.example.com",
				SANs:            []string{"api.example.com", "www.api.example.com"},
				Provider:        "letsencrypt",
				DeploymentName:  "production-nginx",
				AutoRenew:       true,
				RenewDaysBefore: 30,
				AlertEmail:      "ops@example.com",
				Priority:        10,
				Tags:            []string{"production", "api", "critical"},
			},
		},
		Deployments: []DeploymentDef{
			{
				Name:             "production-nginx",
				Platform:         "nginx",
				CertPath:         "/etc/nginx/ssl/cert.pem",
				KeyPath:          "/etc/nginx/ssl/key.pem",
				ChainPath:        "/etc/nginx/ssl/chain.pem",
				RestartCommand:   "systemctl reload nginx",
				PreDeployScript:  "/opt/scripts/backup-certs.sh",
				PostDeployScript: "/opt/scripts/verify-nginx.sh",
				PlatformConfig: map[string]string{
					"config_file": "/etc/nginx/nginx.conf",
					"test_command": "nginx -t",
				},
				Enabled: true,
			},
			{
				Name:           "production-apache",
				Platform:       "apache",
				CertPath:       "/etc/apache2/ssl/cert.pem",
				KeyPath:        "/etc/apache2/ssl/key.pem",
				ChainPath:      "/etc/apache2/ssl/chain.pem",
				RestartCommand: "systemctl reload apache2",
				PlatformConfig: map[string]string{
					"config_file": "/etc/apache2/apache2.conf",
					"test_command": "apachectl configtest",
				},
				Enabled: true,
			},
		},
	}

	ext := strings.ToLower(filepath.Ext(filename))
	var data []byte
	var err error

	if ext == ".yaml" || ext == ".yml" {
		data, err = yaml.Marshal(config)
	} else {
		data, err = json.MarshalIndent(config, "", "  ")
	}

	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(filename, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}
