package platforms

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// F5Platform handles F5 BIG-IP certificate deployments
type F5Platform struct {
	client *http.Client
}

func (p *F5Platform) GetName() string {
	return "f5"
}

func (p *F5Platform) ValidateConfig(config map[string]string) error {
	required := []string{"host", "username", "password", "partition"}
	for _, key := range required {
		if config[key] == "" {
			return fmt.Errorf("missing required config: %s", key)
		}
	}
	return nil
}

func (p *F5Platform) Deploy(certPath, keyPath, chainPath string, config map[string]string) error {
	if p.client == nil {
		p.client = &http.Client{}
	}

	// Authenticate
	token, err := p.authenticate(config)
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	// Upload certificate via iControl REST API
	if err := p.uploadCertificate(token, certPath, keyPath, config); err != nil {
		return fmt.Errorf("certificate upload failed: %w", err)
	}

	return nil
}

func (p *F5Platform) Test(config map[string]string) error {
	// Test API connectivity
	token, err := p.authenticate(config)
	if err != nil {
		return fmt.Errorf("authentication test failed: %w", err)
	}

	if token == "" {
		return fmt.Errorf("received empty authentication token")
	}

	return nil
}

func (p *F5Platform) Restart(config map[string]string) error {
	// F5 BIG-IP doesn't require restart for certificate updates
	// Configuration changes are applied automatically
	return nil
}

func (p *F5Platform) authenticate(config map[string]string) (string, error) {
	authURL := fmt.Sprintf("https://%s/mgmt/shared/authn/login", config["host"])

	authData := map[string]interface{}{
		"username":          config["username"],
		"password":          config["password"],
		"loginProviderName": "tmos",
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

	token, ok := result["token"].(map[string]interface{})["token"].(string)
	if !ok {
		return "", fmt.Errorf("token not found in response")
	}

	return token, nil
}

func (p *F5Platform) uploadCertificate(token, certPath, keyPath string, config map[string]string) error {
	// Implementation would upload certificate via F5 iControl REST API
	// This is a placeholder for the actual implementation
	return fmt.Errorf("F5 certificate upload not yet implemented - requires iControl REST API integration")
}
