package platforms

import (
	"fmt"
)

// AWSPlatform handles AWS certificate deployments (ACM, ELB, CloudFront)
type AWSPlatform struct{}

func (p *AWSPlatform) GetName() string {
	return "aws"
}

func (p *AWSPlatform) ValidateConfig(config map[string]string) error {
	required := []string{"region", "service"}
	for _, key := range required {
		if config[key] == "" {
			return fmt.Errorf("missing required config: %s", key)
		}
	}

	// Validate service type
	validServices := map[string]bool{
		"acm": true, "elb": true, "alb": true, "cloudfront": true, "iam": true,
	}
	if !validServices[config["service"]] {
		return fmt.Errorf("invalid AWS service: %s", config["service"])
	}

	return nil
}

func (p *AWSPlatform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
	return fmt.Errorf("AWS certificate deployment not yet implemented - requires AWS SDK integration")
}

func (p *AWSPlatform) Test(config map[string]string) error {
	return fmt.Errorf("AWS test not yet implemented")
}

func (p *AWSPlatform) Restart(config map[string]string) error {
	// AWS services don't require restart
	return nil
}

// AzurePlatform handles Azure certificate deployments (Key Vault, App Service, Front Door)
type AzurePlatform struct{}

func (p *AzurePlatform) GetName() string {
	return "azure"
}

func (p *AzurePlatform) ValidateConfig(config map[string]string) error {
	required := []string{"subscription_id", "resource_group", "service"}
	for _, key := range required {
		if config[key] == "" {
			return fmt.Errorf("missing required config: %s", key)
		}
	}

	validServices := map[string]bool{
		"keyvault": true, "appservice": true, "frontdoor": true, "applicationgateway": true,
	}
	if !validServices[config["service"]] {
		return fmt.Errorf("invalid Azure service: %s", config["service"])
	}

	return nil
}

func (p *AzurePlatform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
	return fmt.Errorf("Azure certificate deployment not yet implemented - requires Azure SDK integration")
}

func (p *AzurePlatform) Test(config map[string]string) error {
	return fmt.Errorf("Azure test not yet implemented")
}

func (p *AzurePlatform) Restart(config map[string]string) error {
	// Azure services don't require restart
	return nil
}

// GCPPlatform handles GCP certificate deployments (Certificate Manager, Load Balancer)
type GCPPlatform struct{}

func (p *GCPPlatform) GetName() string {
	return "gcp"
}

func (p *GCPPlatform) ValidateConfig(config map[string]string) error {
	required := []string{"project_id", "service"}
	for _, key := range required {
		if config[key] == "" {
			return fmt.Errorf("missing required config: %s", key)
		}
	}

	validServices := map[string]bool{
		"certificatemanager": true, "loadbalancer": true, "cloudcdn": true,
	}
	if !validServices[config["service"]] {
		return fmt.Errorf("invalid GCP service: %s", config["service"])
	}

	return nil
}

func (p *GCPPlatform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
	return fmt.Errorf("GCP certificate deployment not yet implemented - requires GCP SDK integration")
}

func (p *GCPPlatform) Test(config map[string]string) error {
	return fmt.Errorf("GCP test not yet implemented")
}

func (p *GCPPlatform) Restart(config map[string]string) error {
	// GCP services don't require restart
	return nil
}
