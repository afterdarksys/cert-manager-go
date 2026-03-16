package sectigo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"cert-monitor/providers"
)

// Provider implements the providers.Provider interface for Sectigo
type Provider struct {
	username    string
	password    string
	customerURI string
	baseURL     string
	orgID       int
	client      *http.Client
}

// NewProvider creates a new Sectigo provider
func NewProvider(username, password, customerURI, baseURL string, orgID int) *Provider {
	return &Provider{
		username:    username,
		password:    password,
		customerURI: customerURI,
		baseURL:     baseURL,
		orgID:       orgID,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// GetName returns the provider name
func (p *Provider) GetName() string {
	return "sectigo"
}

// IssueCertificate requests a new certificate from Sectigo
func (p *Provider) IssueCertificate(req providers.CertificateRequest) (*providers.Certificate, error) {
	// Prepare request body for Sectigo SSL certificate enrollment
	body := map[string]interface{}{
		"orgId":      p.orgID,
		"csr":        "", // CSR would be generated or provided
		"subjAltNames": req.DNSNames,
		"certType":   19, // SSL certificate type
		"numberServers": 1,
		"serverType":    2,
		"term":          req.ValidityDays / 365,
		"comments":      fmt.Sprintf("Certificate for %s", req.CommonName),
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	// Make API request
	resp, err := p.makeRequest("POST", "/ssl", data)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	// Parse response
	var result struct {
		SSLId          int    `json:"sslId"`
		OrderNumber    string `json:"orderNumber"`
		RenewalMessage string `json:"renewalMessage"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	// Return certificate info
	return &providers.Certificate{
		ID:         fmt.Sprintf("%d", result.SSLId),
		CommonName: req.CommonName,
		DNSNames:   req.DNSNames,
		Status:     "pending",
	}, nil
}

// GetCertificate retrieves a certificate by ID
func (p *Provider) GetCertificate(id string) (*providers.Certificate, error) {
	resp, err := p.makeRequest("GET", fmt.Sprintf("/ssl/%s", id), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		SSLId        int       `json:"sslId"`
		CommonName   string    `json:"commonName"`
		DNSNames     []string  `json:"subjAltNames"`
		SerialNumber string    `json:"serialNumber"`
		CertExpires  time.Time `json:"certExpires"`
		Status       string    `json:"status"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &providers.Certificate{
		ID:           fmt.Sprintf("%d", result.SSLId),
		CommonName:   result.CommonName,
		DNSNames:     result.DNSNames,
		SerialNumber: result.SerialNumber,
		NotAfter:     result.CertExpires,
		Status:       result.Status,
	}, nil
}

// ListCertificates lists all certificates for the organization
func (p *Provider) ListCertificates() ([]*providers.Certificate, error) {
	// List certificates by organization
	resp, err := p.makeRequest("GET", fmt.Sprintf("/ssl?organizationId=%d", p.orgID), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var certificates []struct {
		SSLId        int       `json:"sslId"`
		CommonName   string    `json:"commonName"`
		DNSNames     []string  `json:"subjAltNames"`
		SerialNumber string    `json:"serialNumber"`
		CertExpires  time.Time `json:"certExpires"`
		Status       string    `json:"status"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&certificates); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	var certs []*providers.Certificate
	for _, cert := range certificates {
		certs = append(certs, &providers.Certificate{
			ID:           fmt.Sprintf("%d", cert.SSLId),
			CommonName:   cert.CommonName,
			DNSNames:     cert.DNSNames,
			SerialNumber: cert.SerialNumber,
			NotAfter:     cert.CertExpires,
			Status:       cert.Status,
		})
	}

	return certs, nil
}

// RevokeCertificate revokes a certificate
func (p *Provider) RevokeCertificate(id string, reason string) error {
	body := map[string]interface{}{
		"reason": reason,
	}

	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := p.makeRequest("POST", fmt.Sprintf("/ssl/revoke/%s", id), data)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	return nil
}

// RenewCertificate renews an existing certificate
func (p *Provider) RenewCertificate(id string) (*providers.Certificate, error) {
	resp, err := p.makeRequest("POST", fmt.Sprintf("/ssl/renew/%s", id), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		SSLId       int    `json:"sslId"`
		OrderNumber string `json:"orderNumber"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	// Get the renewed certificate details
	return p.GetCertificate(fmt.Sprintf("%d", result.SSLId))
}

// ValidateConfig checks if the provider is properly configured
func (p *Provider) ValidateConfig() error {
	if p.username == "" {
		return fmt.Errorf("username is required for Sectigo")
	}
	if p.password == "" {
		return fmt.Errorf("password is required for Sectigo")
	}
	if p.customerURI == "" {
		return fmt.Errorf("customer URI is required for Sectigo")
	}
	if p.orgID == 0 {
		return fmt.Errorf("organization ID is required for Sectigo")
	}
	return nil
}

// makeRequest is a helper function to make HTTP requests to the Sectigo API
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

	// Sectigo uses Basic Auth
	req.SetBasicAuth(p.username, p.password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("customerUri", p.customerURI)

	return p.client.Do(req)
}
