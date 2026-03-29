package platforms

import (
	"fmt"
	"os"
)

// GenericPlatform handles generic certificate deployments with custom scripts
type GenericPlatform struct{}

func (p *GenericPlatform) GetName() string {
	return "generic"
}

func (p *GenericPlatform) ValidateConfig(config map[string]string) error {
	// Generic platform is very flexible, minimal validation
	if config["deploy_script"] == "" && config["restart_command"] == "" {
		return fmt.Errorf("either deploy_script or restart_command must be specified")
	}
	return nil
}

func (p *GenericPlatform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
	deployScript := config["deploy_script"]
	if deployScript == "" {
		// Just copy files if no deploy script specified
		targetCertPath := config["cert_path"]
		targetKeyPath := config["key_path"]
		targetChainPath := config["chain_path"]

		if targetCertPath != "" {
			if err := CopyFile(certPath, targetCertPath); err != nil {
				return fmt.Errorf("failed to copy cert: %w", err)
			}
			// Set proper permissions
			os.Chmod(targetCertPath, 0644)
		}

		if targetKeyPath != "" {
			if err := CopyFile(keyPath, targetKeyPath); err != nil {
				return fmt.Errorf("failed to copy key: %w", err)
			}
			// Set restrictive permissions on private key
			os.Chmod(targetKeyPath, 0600)
		}

		if targetChainPath != "" && chainPath != "" {
			if err := CopyFile(chainPath, targetChainPath); err != nil {
				return fmt.Errorf("failed to copy chain: %w", err)
			}
			os.Chmod(targetChainPath, 0644)
		}

		return nil
	}

	// Execute custom deployment script
	command := fmt.Sprintf("%s %s %s %s", deployScript, certPath, keyPath, chainPath)
	result := ExecuteCommand(command)

	if !result.Success {
		return fmt.Errorf("deploy script failed: %s", result.Error)
	}

	return nil
}

func (p *GenericPlatform) Test(config map[string]string) error {
	testScript := config["test_command"]
	if testScript == "" {
		// No test configured
		return nil
	}

	result := ExecuteCommand(testScript)
	if !result.Success {
		return fmt.Errorf("test failed: %s", result.Error)
	}

	return nil
}

func (p *GenericPlatform) Restart(config map[string]string) error {
	restartCmd := config["restart_command"]
	if restartCmd == "" {
		// No restart configured
		return nil
	}

	result := ExecuteCommand(restartCmd)
	if !result.Success {
		return fmt.Errorf("restart failed: %s", result.Error)
	}

	return nil
}
