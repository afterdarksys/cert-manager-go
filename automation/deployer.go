package automation

import (
	"fmt"
	"os"
	"time"

	"cert-monitor/database"
	"cert-monitor/platforms"
)

// Deployer handles automated certificate deployment
type Deployer struct {
	db *database.DB
}

// NewDeployer creates a new deployer instance
func NewDeployer(db *database.DB) *Deployer {
	return &Deployer{db: db}
}

// DeploymentRequest represents a certificate deployment request
type DeploymentRequest struct {
	CertificateID int64
	DeploymentID  int64
	CertPath      string
	KeyPath       string
	ChainPath     string
	DryRun        bool
}

// DeploymentResult contains the result of a deployment
type DeploymentResult struct {
	Success       bool
	DeploymentID  int64
	CertificateID int64
	Platform      string
	Output        string
	Error         string
	ExecutedAt    time.Time
}

// Deploy deploys a certificate to a configured platform
func (d *Deployer) Deploy(req DeploymentRequest) (*DeploymentResult, error) {
	result := &DeploymentResult{
		DeploymentID:  req.DeploymentID,
		CertificateID: req.CertificateID,
		ExecutedAt:    time.Now(),
	}

	// Get deployment configuration
	deployment, err := d.getDeployment(req.DeploymentID)
	if err != nil {
		result.Error = fmt.Sprintf("failed to get deployment config: %v", err)
		return result, err
	}

	if !deployment.Enabled {
		result.Error = "deployment is disabled"
		return result, fmt.Errorf("deployment is disabled")
	}

	result.Platform = deployment.Platform

	// Get platform handler
	platform, err := platforms.GetPlatform(deployment.Platform)
	if err != nil {
		result.Error = fmt.Sprintf("failed to get platform handler: %v", err)
		return result, err
	}

	// Execute pre-deploy script if configured
	if deployment.PreDeployScript != "" && !req.DryRun {
		scriptResult := platforms.ExecuteCommand(deployment.PreDeployScript)
		result.Output += fmt.Sprintf("Pre-deploy script output:\n%s\n", scriptResult.Output)
		if !scriptResult.Success {
			result.Error = fmt.Sprintf("pre-deploy script failed: %s", scriptResult.Error)
			d.recordDeploymentHistory(req.DeploymentID, req.CertificateID, "pre-deploy", "failed", result.Output, result.Error)
			return result, fmt.Errorf("pre-deploy script failed")
		}
	}

	// Validate platform configuration
	config := parseConfig(deployment.Config)
	if err := platform.ValidateConfig(config); err != nil {
		result.Error = fmt.Sprintf("platform config validation failed: %v", err)
		return result, err
	}

	// Deploy certificate
	if !req.DryRun {
		if err := platform.Deploy(req.CertPath, req.KeyPath, req.ChainPath, config); err != nil {
			result.Error = fmt.Sprintf("deployment failed: %v", err)
			d.recordDeploymentHistory(req.DeploymentID, req.CertificateID, "deploy", "failed", result.Output, result.Error)
			return result, err
		}
		result.Output += "Certificate deployed successfully\n"
	} else {
		result.Output += "DRY RUN: Would deploy certificate\n"
	}

	// Test deployment if configured
	if err := platform.Test(config); err != nil {
		result.Error = fmt.Sprintf("post-deployment test failed: %v", err)
		if !req.DryRun {
			d.recordDeploymentHistory(req.DeploymentID, req.CertificateID, "test", "failed", result.Output, result.Error)
		}
		return result, err
	}
	result.Output += "Platform test passed\n"

	// Restart/reload service if needed
	if deployment.RestartCommand != "" && !req.DryRun {
		if err := platform.Restart(config); err != nil {
			result.Error = fmt.Sprintf("restart failed: %v", err)
			d.recordDeploymentHistory(req.DeploymentID, req.CertificateID, "restart", "failed", result.Output, result.Error)
			return result, err
		}
		result.Output += "Service restarted successfully\n"
	}

	// Execute post-deploy script if configured
	if deployment.PostDeployScript != "" && !req.DryRun {
		scriptResult := platforms.ExecuteCommand(deployment.PostDeployScript)
		result.Output += fmt.Sprintf("Post-deploy script output:\n%s\n", scriptResult.Output)
		if !scriptResult.Success {
			result.Error = fmt.Sprintf("post-deploy script failed: %s", scriptResult.Error)
			d.recordDeploymentHistory(req.DeploymentID, req.CertificateID, "post-deploy", "failed", result.Output, result.Error)
			return result, fmt.Errorf("post-deploy script failed")
		}
	}

	result.Success = true

	// Record successful deployment
	if !req.DryRun {
		d.recordDeploymentHistory(req.DeploymentID, req.CertificateID, "deploy", "success", result.Output, "")
	}

	return result, nil
}

// AutoDeploy automatically deploys expiring certificates
func (d *Deployer) AutoDeploy(daysThreshold int) ([]*DeploymentResult, error) {
	// Get expiring certificates
	certs, err := d.db.GetExpiringCertificates(daysThreshold)
	if err != nil {
		return nil, fmt.Errorf("failed to get expiring certificates: %w", err)
	}

	var results []*DeploymentResult

	for _, cert := range certs {
		if cert.DeploymentID == 0 {
			continue // Skip certificates without deployment configuration
		}

		req := DeploymentRequest{
			CertificateID: cert.ID,
			DeploymentID:  cert.DeploymentID,
			CertPath:      cert.CertPath,
			KeyPath:       cert.KeyPath,
			ChainPath:     cert.ChainPath,
			DryRun:        false,
		}

		result, err := d.Deploy(req)
		if err != nil {
			// Continue with other deployments even if one fails
			results = append(results, result)
			continue
		}

		results = append(results, result)
	}

	return results, nil
}

func (d *Deployer) getDeployment(id int64) (*database.Deployment, error) {
	// This would query the database for deployment configuration
	// For now, returning a placeholder
	return nil, fmt.Errorf("not yet implemented")
}

func (d *Deployer) recordDeploymentHistory(deploymentID, certID int64, action, status, output, errMsg string) error {
	history := &database.DeploymentHistory{
		DeploymentID:  deploymentID,
		CertificateID: certID,
		Action:        action,
		Status:        status,
		Output:        output,
		Error:         errMsg,
		ExecutedAt:    time.Now(),
	}
	// Save to database
	_ = history
	return nil
}

func parseConfig(jsonConfig string) map[string]string {
	// Parse JSON config to map
	// For now, returning empty map
	return make(map[string]string)
}

// ValidateDeployment validates a deployment configuration without deploying
func (d *Deployer) ValidateDeployment(deploymentID int64) error {
	deployment, err := d.getDeployment(deploymentID)
	if err != nil {
		return fmt.Errorf("failed to get deployment: %w", err)
	}

	platform, err := platforms.GetPlatform(deployment.Platform)
	if err != nil {
		return fmt.Errorf("failed to get platform: %w", err)
	}

	config := parseConfig(deployment.Config)
	return platform.ValidateConfig(config)
}

// TestDeployment tests a deployment without actually deploying
func (d *Deployer) TestDeployment(deploymentID int64) error {
	deployment, err := d.getDeployment(deploymentID)
	if err != nil {
		return fmt.Errorf("failed to get deployment: %w", err)
	}

	platform, err := platforms.GetPlatform(deployment.Platform)
	if err != nil {
		return fmt.Errorf("failed to get platform: %w", err)
	}

	config := parseConfig(deployment.Config)
	return platform.Test(config)
}

// BackupCertificate creates a backup of certificate files
func BackupCertificate(certPath, keyPath, chainPath string) error {
	backupDir := fmt.Sprintf("./backups/%s", time.Now().Format("20060102-150405"))
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return fmt.Errorf("failed to create backup directory: %w", err)
	}

	if certPath != "" {
		if err := copyFile(certPath, fmt.Sprintf("%s/cert.pem", backupDir)); err != nil {
			return fmt.Errorf("failed to backup certificate: %w", err)
		}
	}

	if keyPath != "" {
		if err := copyFile(keyPath, fmt.Sprintf("%s/key.pem", backupDir)); err != nil {
			return fmt.Errorf("failed to backup key: %w", err)
		}
	}

	if chainPath != "" {
		if err := copyFile(chainPath, fmt.Sprintf("%s/chain.pem", backupDir)); err != nil {
			return fmt.Errorf("failed to backup chain: %w", err)
		}
	}

	return nil
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0600)
}
