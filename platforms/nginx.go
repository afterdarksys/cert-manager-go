package platforms

import (
	"fmt"
)

// NginxPlatform handles NGINX certificate deployments
type NginxPlatform struct{}

func (p *NginxPlatform) GetName() string {
	return "nginx"
}

func (p *NginxPlatform) ValidateConfig(config map[string]string) error {
	required := []string{"config_file"}
	for _, key := range required {
		if config[key] == "" {
			return fmt.Errorf("missing required config: %s", key)
		}
	}
	return nil
}

func (p *NginxPlatform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
	// Backup existing certificates
	if err := BackupFile(certPath); err != nil {
		return fmt.Errorf("backup cert failed: %w", err)
	}
	if err := BackupFile(keyPath); err != nil {
		return fmt.Errorf("backup key failed: %w", err)
	}

	// Test configuration before deployment
	if err := p.Test(config); err != nil {
		return fmt.Errorf("pre-deployment test failed: %w", err)
	}

	return nil
}

func (p *NginxPlatform) Test(config map[string]string) error {
	testCmd := config["test_command"]
	if testCmd == "" {
		testCmd = "nginx -t"
	}

	result := ExecuteCommand(testCmd)
	if !result.Success {
		return fmt.Errorf("nginx test failed: %s", result.Error)
	}

	return nil
}

func (p *NginxPlatform) Restart(config map[string]string) error {
	restartCmd := config["restart_command"]
	if restartCmd == "" {
		restartCmd = "systemctl reload nginx"
	}

	result := ExecuteCommand(restartCmd)
	if !result.Success {
		return fmt.Errorf("nginx restart failed: %s", result.Error)
	}

	return nil
}
