## Certificate Monitor - Enhanced Features

This toolkit now includes comprehensive certificate management, DNS security checking, and automated deployment capabilities.

### ✅ Currently Supported Features

#### 1. DNS Security Checking (CAA, TLSA, DANE, MTA-STS)

**Module**: `dns/`

Provides DNS-based security validation:
- **CAA Records**: Certificate Authority Authorization checking
- **TLSA/DANE**: DNS-based Authentication of Named Entities
- **MTA-STS**: Mail Transfer Agent Strict Transport Security

```go
checker := dns.NewDNSSecurityChecker()

// Check CAA records
caaResult := checker.CheckCAA("example.com")

// Check TLSA/DANE records
tlsaResult := checker.CheckTLSA("example.com", 443, cert)

// Check MTA-STS policy
mtastsResult := checker.CheckMTASTS("example.com")

// Run all checks
allResults := checker.CheckAll("example.com", 443, cert)
```

#### 2. SQLite Database for Certificate Tracking

**Module**: `database/`

Comprehensive certificate lifecycle tracking with metadata:
- Certificate details (CN, SANs, issuer, expiration)
- Owner information (owner, email, department, cost center)
- Financial tracking (price, renewal price, vendor, PO number)
- Support details (support email, phone)
- Deployment associations
- High-value cert definitions
- Deployment history
- DNS record tracking

**Schema Tables**:
- `certificates` - Certificate records with full metadata
- `deployments` - Deployment configurations
- `deployment_history` - Audit trail of deployments
- `high_value_certs` - Critical certificate definitions
- `dns_records` - DNS security record tracking

#### 3. YAML + JSON Configuration Support

**Module**: `config.go`

Supports both YAML and JSON configuration files:
- Auto-detects format by file extension (.yaml, .yml, .json)
- High-value cert definitions
- Deployment configurations
- Provider settings

See `config.example.yaml` for a complete example.

#### 4. High-Value Certificate Definitions

Define and track critical certificates with:
- Priority levels (1-10)
- Auto-renewal settings
- Alert email addresses
- Tags for categorization
- Associated deployment configurations
- Owner and cost tracking

#### 5. Platform-Specific Handlers

**Module**: `platforms/`

Supports multiple deployment platforms:

**Traditional Web Servers**:
- **NGINX**: Automated certificate deployment and reload
- **Apache**: Certificate deployment with graceful reload

**Load Balancers/ADCs**:
- **A10 Networks**: aXAPI integration (placeholder)
- **F5 BIG-IP**: iControl REST API integration (placeholder)

**Cloud Providers**:
- **AWS**: ACM, ELB, ALB, CloudFront, IAM (placeholder)
- **Azure**: Key Vault, App Service, Front Door, Application Gateway (placeholder)
- **GCP**: Certificate Manager, Load Balancer, Cloud CDN (placeholder)

**Generic/Custom**:
- Generic platform with custom scripts
- Flexible deployment with pre/post hooks

Each platform supports:
- Configuration validation
- Pre-deployment testing
- Automated deployment
- Service restart/reload
- Post-deployment verification

#### 6. CSR Generation and PKCS12 Support

**Module**: `crypto/`

**CSR Operations**:
```go
// Generate CSR and private key
req := crypto.CSRRequest{
    CommonName:   "api.example.com",
    Organization: "Example Inc",
    DNSNames:     []string{"api.example.com", "www.api.example.com"},
    KeySize:      2048,
}
csrPEM, keyPEM, err := crypto.GenerateCSR(req)

// Load existing CSR
csr, err := crypto.LoadCSR("/path/to/csr.pem")
```

**PKCS12 Operations**:
```go
// Export to PKCS12
config := crypto.PKCS12Config{
    CertPath:     "/path/to/cert.pem",
    KeyPath:      "/path/to/key.pem",
    ChainPath:    "/path/to/chain.pem",
    Password:     "secret",
    FriendlyName: "My Certificate",
}
p12Data, err := crypto.ExportPKCS12(config)
crypto.SavePKCS12("/path/to/cert.p12", p12Data)

// Import from PKCS12
cert, key, chain, err := crypto.ImportPKCS12("/path/to/cert.p12", "secret")
```

#### 7. Automated Deployment with Restart Capabilities

**Module**: `automation/`

Automated certificate deployment orchestration:
- Pre-deployment backups
- Pre-deployment script execution
- Platform-specific deployment
- Configuration testing
- Service restart/reload
- Post-deployment verification
- Audit logging

```go
deployer := automation.NewDeployer(db)

// Deploy a certificate
req := automation.DeploymentRequest{
    CertificateID: 123,
    DeploymentID:  456,
    CertPath:      "/tmp/cert.pem",
    KeyPath:       "/tmp/key.pem",
    ChainPath:     "/tmp/chain.pem",
    DryRun:        false,
}
result, err := deployer.Deploy(req)

// Auto-deploy expiring certificates
results, err := deployer.AutoDeploy(30) // Deploy certs expiring within 30 days
```

#### 8. Certificate Metadata Tracking

Tracks comprehensive metadata for each certificate:
- **Owner Information**: owner, owner_email
- **Organization**: department, cost_center
- **Financial**: price, renewal_price, vendor, purchase_order
- **Support**: support_email, support_phone
- **Notes**: Additional information

This enables:
- Cost tracking and reporting
- Ownership accountability
- Support escalation
- Compliance documentation

### Configuration Examples

#### High-Value Certificate Definition

```yaml
high_value_certs:
  - name: production-api-gateway
    common_name: api.example.com
    sans:
      - api.example.com
      - api-v2.example.com
    provider: letsencrypt
    deployment: production-nginx-cluster
    auto_renew: true
    renew_days_before: 30
    alert_email: ops-team@example.com
    priority: 10
    tags:
      - production
      - critical
      - api
```

#### Deployment Configuration

```yaml
deployments:
  - name: production-nginx-cluster
    platform: nginx
    cert_path: /etc/nginx/ssl/cert.pem
    key_path: /etc/nginx/ssl/key.pem
    chain_path: /etc/nginx/ssl/chain.pem
    restart_command: systemctl reload nginx
    pre_deploy_script: /opt/scripts/backup-certs.sh
    post_deploy_script: /opt/scripts/verify-health.sh
    platform_config:
      config_file: /etc/nginx/nginx.conf
      test_command: nginx -t
    enabled: true
```

### Usage Examples

#### Initialize Configuration

```bash
# Create example YAML config
./cert-monitor config -init -file config.yaml

# Create example JSON config
./cert-monitor config -init -file config.json
```

#### Monitor with DNS Security Checks

```bash
# Monitor certificate with DNS security validation
./cert-monitor monitor -host example.com -check-dns

# Check CAA, TLSA, and MTA-STS records
./cert-monitor dns-check -domain example.com
```

#### Certificate Management with CSR

```bash
# Generate CSR
./cert-monitor csr -generate -domain api.example.com -out api.csr

# Issue certificate from CSR
./cert-monitor manage -action issue-csr -csr api.csr -provider letsencrypt
```

#### Export to PKCS12

```bash
# Export certificate to PKCS12 format
./cert-monitor export-p12 -cert /path/to/cert.pem -key /path/to/key.pem -out cert.p12
```

#### Automated Deployment

```bash
# Deploy a certificate
./cert-monitor deploy -cert-id 123 -deployment production-nginx

# Test deployment without applying
./cert-monitor deploy -cert-id 123 -deployment production-nginx -dry-run

# Auto-deploy expiring certificates
./cert-monitor auto-deploy -days 30
```

### Database Queries

```bash
# List expiring certificates
./cert-monitor db -query "expiring" -days 30

# List certificates by owner
./cert-monitor db -query "by-owner" -owner "ops-team@example.com"

# List certificates by department
./cert-monitor db -query "by-department" -department "Engineering"

# Cost report
./cert-monitor db -report "cost" -year 2024
```

### Integration Examples

#### Pre-deployment Script

```bash
#!/bin/bash
# backup-certs.sh
BACKUP_DIR="/opt/backups/certs/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
cp /etc/nginx/ssl/* "$BACKUP_DIR/"
echo "Backed up certificates to $BACKUP_DIR"
```

#### Post-deployment Script

```bash
#!/bin/bash
# verify-health.sh
curl -f https://api.example.com/health || exit 1
echo "Health check passed"
```

### Next Steps

To start using these features:

1. Initialize configuration: `./cert-monitor config -init -file config.yaml`
2. Edit `config.yaml` with your settings
3. Define high-value certificates
4. Configure deployments
5. Set up automation: `./cert-monitor auto-deploy -days 30`

### Dependencies

The following Go modules are required:

```
github.com/miekg/dns
github.com/mattn/go-sqlite3
gopkg.in/yaml.v3
software.sslmate.com/src/go-pkcs12
```

Run `go mod tidy` to install dependencies.
