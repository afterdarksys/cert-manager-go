package platforms

import (
	"fmt"
)

// ApachePlatform handles Apache certificate deployments
type ApachePlatform struct{}

func (p *ApachePlatform) GetName() string {
	return "apache"
}

func (p *ApachePlatform) ValidateConfig(config map[string]string) error {
	required := []string{"config_file"}
	for _, key := range required {
		if config[key] == "" {
			return fmt.Errorf("missing required config: %s", key)
		}
	}
	return nil
}

func (p *ApachePlatform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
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

func (p *ApachePlatform) Test(config map[string]string) error {
	testCmd := config["test_command"]
	if testCmd == "" {
		testCmd = "apachectl configtest"
	}

	result := ExecuteCommand(testCmd)
	if !result.Success {
		return fmt.Errorf("apache test failed: %s", result.Error)
	}

	return nil
}

func (p *ApachePlatform) Restart(config map[string]string) error {
	restartCmd := config["restart_command"]
	if restartCmd == "" {
		restartCmd = "systemctl reload apache2"
	}

	result := ExecuteCommand(restartCmd)
	if !result.Success {
		return fmt.Errorf("apache restart failed: %s", result.Error)
	}

	return nil
}
