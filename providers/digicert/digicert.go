package digicert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"cert-monitor/providers"
)

// Provider implements the providers.Provider interface for DigiCert
type Provider struct {
	apiKey       string
	baseURL      string
	organization string
	client       *http.Client
}

// NewProvider creates a new DigiCert provider
func NewProvider(apiKey, baseURL, organization string) *Provider {
	return &Provider{
		apiKey:       apiKey,
		baseURL:      baseURL,
		organization: organization,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// GetName returns the provider name
func (p *Provider) GetName() string {
	return "digicert"
}

// IssueCertificate requests a new certificate from DigiCert
func (p *Provider) IssueCertificate(req providers.CertificateRequest) (*providers.Certificate, error) {
	// Prepare request body
	body := map[string]interface{}{
		"certificate": map[string]interface{}{
			"common_name": req.CommonName,
			"dns_names":   req.DNSNames,
			"organization": map[string]string{
				"name": req.Organization,
			},
		},
		"validity_years": req.ValidityDays / 365,
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	// Make API request
	resp, err := p.makeRequest("POST", "/order/certificate/ssl_plus", data)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	// Parse response
	var result struct {
		ID          int    `json:"id"`
		OrderNumber string `json:"order_number"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	// Return certificate info
	return &providers.Certificate{
		ID:         fmt.Sprintf("%d", result.ID),
		CommonName: req.CommonName,
		DNSNames:   req.DNSNames,
		Status:     "pending",
	}, nil
}

// GetCertificate retrieves a certificate by ID
func (p *Provider) GetCertificate(id string) (*providers.Certificate, error) {
	resp, err := p.makeRequest("GET", fmt.Sprintf("/certificate/%s", id), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		ID           int       `json:"id"`
		CommonName   string    `json:"common_name"`
		DNSNames     []string  `json:"dns_names"`
		SerialNumber string    `json:"serial_number"`
		ValidFrom    time.Time `json:"valid_from"`
		ValidTill    time.Time `json:"valid_till"`
		Status       string    `json:"status"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &providers.Certificate{
		ID:           fmt.Sprintf("%d", result.ID),
		CommonName:   result.CommonName,
		DNSNames:     result.DNSNames,
		SerialNumber: result.SerialNumber,
		NotBefore:    result.ValidFrom,
		NotAfter:     result.ValidTill,
		Status:       result.Status,
	}, nil
}

// ListCertificates lists all certificates
func (p *Provider) ListCertificates() ([]*providers.Certificate, error) {
	resp, err := p.makeRequest("GET", "/certificate", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		Certificates []struct {
			ID           int       `json:"id"`
			CommonName   string    `json:"common_name"`
			DNSNames     []string  `json:"dns_names"`
			SerialNumber string    `json:"serial_number"`
			ValidFrom    time.Time `json:"valid_from"`
			ValidTill    time.Time `json:"valid_till"`
			Status       string    `json:"status"`
		} `json:"certificates"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	var certs []*providers.Certificate
	for _, cert := range result.Certificates {
		certs = append(certs, &providers.Certificate{
			ID:           fmt.Sprintf("%d", cert.ID),
			CommonName:   cert.CommonName,
			DNSNames:     cert.DNSNames,
			SerialNumber: cert.SerialNumber,
			NotBefore:    cert.ValidFrom,
			NotAfter:     cert.ValidTill,
			Status:       cert.Status,
		})
	}

	return certs, nil
}

// RevokeCertificate revokes a certificate
func (p *Provider) RevokeCertificate(id string, reason string) error {
	body := map[string]interface{}{
		"comments": reason,
	}

	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := p.makeRequest("PUT", fmt.Sprintf("/certificate/%s/revoke", id), data)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	return nil
}

// RenewCertificate renews an existing certificate
func (p *Provider) RenewCertificate(id string) (*providers.Certificate, error) {
	resp, err := p.makeRequest("POST", fmt.Sprintf("/certificate/%s/renew", id), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		ID int `json:"id"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	// Get the renewed certificate details
	return p.GetCertificate(fmt.Sprintf("%d", result.ID))
}

// ValidateConfig checks if the provider is properly configured
func (p *Provider) ValidateConfig() error {
	if p.apiKey == "" {
		return fmt.Errorf("API key is required for DigiCert")
	}
	if p.baseURL == "" {
		return fmt.Errorf("base URL is required")
	}
	return nil
}

// makeRequest is a helper function to make HTTP requests to the DigiCert API
func (p *Provider) makeRequest(method, path string, body []byte) (*http.Response, error) {
	url := p.baseURL + path

	var req *http.Request
	var err error

	if body != nil {
		req, err = http.NewRequest(method, url, bytes.NewReader(body))
	} else {
		req, err = http.NewRequest(method, url, nil)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("X-DC-DEVKEY", p.apiKey)
	req.Header.Set("Content-Type", "application/json")

	return p.client.Do(req)
}
