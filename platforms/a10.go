package platforms

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// A10Platform handles A10 ADC certificate deployments
type A10Platform struct {
	client *http.Client
}

func (p *A10Platform) GetName() string {
	return "a10"
}

func (p *A10Platform) ValidateConfig(config map[string]string) error {
	required := []string{"host", "username", "password", "partition"}
	for _, key := range required {
		if config[key] == "" {
			return fmt.Errorf("missing required config: %s", key)
		}
	}
	return nil
}

func (p *A10Platform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
	if p.client == nil {
		p.client = &http.Client{}
	}

	// Authenticate and get token
	token, err := p.authenticate(config)
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	// Upload certificate via API
	if err := p.uploadCertificate(token, certPath, keyPath, config); err != nil {
		return fmt.Errorf("certificate upload failed: %w", err)
	}

	return nil
}

func (p *A10Platform) Test(config map[string]string) error {
	// Test API connectivity
	token, err := p.authenticate(config)
	if err != nil {
		return fmt.Errorf("authentication test failed: %w", err)
	}

	// Verify token is valid
	if token == "" {
		return fmt.Errorf("received empty authentication token")
	}

	return nil
}

func (p *A10Platform) Restart(config map[string]string) error {
	// A10 ADC doesn't require restart for certificate updates
	// The configuration is applied automatically
	return nil
}

func (p *A10Platform) authenticate(config map[string]string) (string, error) {
	authURL := fmt.Sprintf("https://%s/axapi/v3/auth", config["host"])

	authData := map[string]interface{}{
		"credentials": map[string]string{
			"username": config["username"],
			"password": config["password"],
		},
	}

	jsonData, _ := json.Marshal(authData)

	resp, err := p.client.Post(authURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("authentication failed with status: %d", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", err
	}

	authResp, ok := result["authresponse"].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("invalid authentication response")
	}

	token, ok := authResp["signature"].(string)
	if !ok {
		return "", fmt.Errorf("token not found in response")
	}

	return token, nil
}

func (p *A10Platform) uploadCertificate(token, certPath, keyPath string, config map[string]string) error {
	// Implementation would upload certificate via A10 aXAPI
	// This is a placeholder for the actual implementation
	return fmt.Errorf("A10 certificate upload not yet implemented - requires aXAPI integration")
}
