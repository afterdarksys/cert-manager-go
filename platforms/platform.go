package platforms

import (
	"fmt"
	"os/exec"
	"strings"
)

// Platform represents a deployment platform handler
type Platform interface {
	// GetName returns the platform name
	GetName() string

	// ValidateConfig validates the platform configuration
	ValidateConfig(config map[string]string) error

	// Deploy deploys a certificate to the platform
	Deploy(certPath, keyPath, chainPath string, config map[string]string) error

	// Test tests the platform configuration
	Test(config map[string]string) error

	// Restart restarts the platform service
	Restart(config map[string]string) error
}

// DeploymentResult contains the result of a deployment operation
type DeploymentResult struct {
	Success bool
	Output  string
	Error   string
}

// ExecuteCommand executes a shell command and returns the result
func ExecuteCommand(command string) DeploymentResult {
	cmd := exec.Command("sh", "-c", command)
	output, err := cmd.CombinedOutput()

	result := DeploymentResult{
		Success: err == nil,
		Output:  string(output),
	}

	if err != nil {
		result.Error = err.Error()
	}

	return result
}

// CopyFile copies a file using the system cp command
func CopyFile(src, dst string) error {
	cmd := exec.Command("cp", src, dst)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("copy failed: %s: %w", string(output), err)
	}
	return nil
}

// BackupFile creates a backup of a file
func BackupFile(path string) error {
	backupPath := path + ".backup"
	return CopyFile(path, backupPath)
}

// GetPlatform returns a platform handler by name
func GetPlatform(name string) (Platform, error) {
	name = strings.ToLower(name)

	switch name {
	case "nginx":
		return &NginxPlatform{}, nil
	case "apache":
		return &ApachePlatform{}, nil
	case "a10":
		return &A10Platform{}, nil
	case "f5":
		return &F5Platform{}, nil
	case "aws":
		return &AWSPlatform{}, nil
	case "azure":
		return &AzurePlatform{}, nil
	case "gcp":
		return &GCPPlatform{}, nil
	case "generic":
		return &GenericPlatform{}, nil
	default:
		return nil, fmt.Errorf("unknown platform: %s", name)
	}
}
