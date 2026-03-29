# Certificate Monitor

A comprehensive enterprise-grade Go utility for SSL/TLS certificate monitoring, management, automated deployment, and DNS security validation.

## Features

### 🔍 Certificate Monitoring
- Check certificate expiration for any host
- Monitor multiple hosts from a file
- Configurable warning threshold
- Detailed certificate information (issuer, validity period, etc.)
- Summary report with expiring/expired certificates
- **DNS security validation (CAA, TLSA/DANE, MTA-STS)**

### 🔐 Certificate Management
- **Let's Encrypt** integration (ACME protocol) - Default provider
- **DigiCert** API support for enterprise certificates
- **Sectigo** Certificate Manager integration
- Issue, list, revoke, and renew certificates
- Multi-provider support with easy switching
- **CSR generation and import**
- **PKCS12 export/import support**

### 🚨 Security Scanning
- Scan local directories for certificates and private keys
- Git repository scanning (current state and history)
- Detect accidentally committed secrets
- Severity-based finding reports
- Support for scanning git commit history
- **DNS security record validation**

### 🗄️ Database & Tracking
- **SQLite database for certificate lifecycle tracking**
- Comprehensive metadata tracking:
  - Owner information (name, email, department, cost center)
  - Financial tracking (price, renewal price, vendor, PO number)
  - Support details (email, phone)
  - Custom notes and tags
- High-value certificate definitions
- Deployment history and audit trail

### 🚀 Automated Deployment
- **Multi-platform certificate deployment**
- Support for NGINX, Apache, A10, F5, AWS, Azure, GCP
- Pre/post-deployment script execution
- Automated service restart/reload
- Configuration validation and testing
- Dry-run mode for safe testing
- Deployment rollback capabilities

### 🌐 DNS Security Validation
- **CAA (Certificate Authority Authorization)** record checking
- **TLSA/DANE** (DNS-based Authentication) validation
- **MTA-STS** (Mail Transfer Agent Strict Transport Security) policy checking
- Certificate hash verification against TLSA records

## Installation

```bash
# Clone repository
git clone <repository-url>
cd cert-monitor

# Install dependencies
go mod tidy

# Build
go build

# Optional: Install globally
go install
```

## Quick Start

```bash
# Initialize configuration (YAML or JSON)
./cert-monitor config -init -file config.yaml

# Edit config.yaml with your settings

# Monitor a host with DNS security checks
./cert-monitor monitor -host example.com

# Scan for accidentally committed certificates
./cert-monitor scan -git -path .

# Deploy a certificate (dry run first)
./cert-monitor deploy -cert-id 123 -deployment production-nginx -dry-run
```

## Usage

### Monitor Command - Check Certificate Expiration

#### Check a single host
```bash
./cert-monitor monitor -host google.com
```

#### Check with custom port
```bash
./cert-monitor monitor -host example.com -port 8443
```

#### Monitor multiple hosts
Create a hosts file (e.g., `hosts.txt`):
```
google.com
github.com
example.com:8443
```

Then run:
```bash
./cert-monitor monitor -hosts-file hosts.txt
```

#### Set warning threshold
```bash
./cert-monitor monitor -host example.com -warn-days 60
```

### Scan Command - Find Certificates and Keys

#### Scan current directory
```bash
./cert-monitor scan
```

#### Scan specific path
```bash
./cert-monitor scan -path /path/to/project
```

#### Scan git repository
```bash
./cert-monitor scan -path /path/to/repo -git
```

#### Scan git history (last 100 commits)
```bash
./cert-monitor scan -path /path/to/repo -git -history
```

#### Scan more commits
```bash
./cert-monitor scan -path /path/to/repo -git -history -commits 500
```

### Manage Command - Certificate Management via APIs

#### Initialize configuration
```bash
./cert-monitor config -init
```

This creates a `config.json` file. Edit it with your API credentials:

```json
{
  "default_provider": "letsencrypt",
  "letsencrypt": {
    "email": "your-email@example.com",
    "directory_url": "",
    "account_key_path": "./letsencrypt-account.key",
    "use_staging": false
  },
  "digicert": {
    "api_key": "your-digicert-api-key",
    "base_url": "",
    "organization": "Your Organization"
  },
  "sectigo": {
    "username": "your-sectigo-username",
    "password": "your-sectigo-password",
    "customer_uri": "your-customer-uri",
    "base_url": "",
    "org_id": 0
  }
}
```

#### List certificates
```bash
./cert-monitor manage -action list
```

#### Issue a new certificate
```bash
./cert-monitor manage -action issue -domain example.com
```

#### Revoke a certificate
```bash
./cert-monitor manage -action revoke -cert-id 12345
```

#### Renew a certificate
```bash
./cert-monitor manage -action renew -cert-id 12345
```

#### Use specific provider
```bash
./cert-monitor manage -action list -provider digicert
```

## Commands

### monitor
Monitor SSL/TLS certificates on remote hosts

**Options:**
- `-host`: Single host to check (e.g., `google.com`)
- `-port`: Port to connect to (default: 443)
- `-hosts-file`: File containing list of hosts (one per line)
- `-warn-days`: Warn if certificate expires within this many days (default: 30)

### scan
Scan local files and git repositories for certificates and private keys

**Options:**
- `-path`: Path to scan (default: current directory)
- `-git`: Scan as git repository
- `-history`: Scan git commit history (requires `-git`)
- `-commits`: Number of commits to scan (default: 100)
- `-verbose`: Show verbose output including low severity findings

### manage
Manage certificates via API providers (Let's Encrypt, DigiCert, Sectigo)

**Options:**
- `-action`: Action to perform: `issue`, `list`, `revoke`, `renew`
- `-provider`: Provider to use: `letsencrypt`, `digicert`, `sectigo` (default: from config)
- `-config`: Configuration file path (default: `config.json`)
- `-domain`: Domain name for certificate (for `issue` action)
- `-cert-id`: Certificate ID (for `revoke` and `renew` actions)

### config
Manage configuration

**Options:**
- `-init`: Initialize example configuration file
- `-file`: Configuration file path (supports .json, .yaml, .yml)

## New Features

### DNS Security Checking

Validate DNS security records for your domains:

```bash
# Check all DNS security records
./cert-monitor dns-check -domain example.com

# Check specific record types
./cert-monitor dns-check -domain example.com -type CAA
./cert-monitor dns-check -domain example.com -type TLSA -port 443
./cert-monitor dns-check -domain example.com -type MTA-STS
```

### Certificate Database

Track certificates with comprehensive metadata:

```bash
# Import certificate to database
./cert-monitor db-import -cert /path/to/cert.pem -owner "ops@example.com" \
  -department "Engineering" -cost-center "ENG-001" -price 199.99

# Query certificates
./cert-monitor db-query -expiring 30
./cert-monitor db-query -owner "ops@example.com"
./cert-monitor db-query -department "Engineering"

# Generate cost report
./cert-monitor db-report -type cost -year 2024
```

### High-Value Certificate Definitions

Define critical certificates in your config:

```yaml
high_value_certs:
  - name: production-api
    common_name: api.example.com
    sans:
      - api.example.com
      - api-v2.example.com
    provider: letsencrypt
    deployment: production-nginx
    auto_renew: true
    renew_days_before: 30
    alert_email: ops@example.com
    priority: 10
    tags:
      - production
      - critical
```

### Automated Deployment

Deploy certificates to multiple platforms:

```bash
# Deploy to NGINX
./cert-monitor deploy -cert-id 123 -deployment production-nginx

# Deploy to Apache
./cert-monitor deploy -cert-id 123 -deployment production-apache

# Deploy to A10 ADC
./cert-monitor deploy -cert-id 123 -deployment production-a10

# Deploy to F5 BIG-IP
./cert-monitor deploy -cert-id 123 -deployment production-f5

# Auto-deploy expiring certificates
./cert-monitor auto-deploy -days 30
```

### CSR and PKCS12 Operations

```bash
# Generate CSR
./cert-monitor csr-generate -domain api.example.com -org "Example Inc" \
  -output api.csr -key-output api.key

# Export to PKCS12
./cert-monitor export-pkcs12 -cert /path/to/cert.pem \
  -key /path/to/key.pem -output cert.p12 -password secret

# Import from PKCS12
./cert-monitor import-pkcs12 -input cert.p12 -password secret \
  -cert-output cert.pem -key-output key.pem
```

## Example Outputs

### Monitor Output
```
🔐 Certificate Monitor
================================================================================

📜 google.com
   Common Name: *.google.com
   Issuer: GTS CA 1C3
   Valid From: 2024-11-18 08:42:39
   Valid Until: 2025-02-10 08:42:38
   Status: ✅ Valid (52 days left)

================================================================================
Summary: 1 healthy, 0 expiring soon, 0 expired
```

### Scan Output
```
🔍 Certificate & Key Scanner
================================================================================

Scanning directory: ./my-project

🔴 HIGH SEVERITY:
   ./config/private.key:1
   Type: private_key
   Details: Private key found: RSA PRIVATE KEY (RSA)

🟡 MEDIUM SEVERITY:
   ./certs/server.crt:1
   Type: certificate
   Details: Certificate: CN=example.com, Issuer=Let's Encrypt, Expires=2025-06-15

================================================================================
Summary: 1 high, 1 medium, 0 low

⚠️  WARNING: Private keys found! These should not be committed to version control.
```

### Manage Output
```
🔐 Certificate Management (letsencrypt)
================================================================================

Issuing certificate for example.com...
Certificate issued successfully!
ID: abc123
Status: pending
```

## Use Cases

### Monitoring
- Monitor certificate expiration for production services
- Set up cron jobs to check daily and alert on expiring certs
- Audit certificate status across multiple domains
- Verify certificate deployment after renewal

### Security Scanning
- Pre-commit hooks to prevent committing secrets
- Security audits of codebases
- Compliance checks for sensitive data
- Historical analysis of git repositories

### Certificate Management
- Automated certificate issuance via Let's Encrypt
- Enterprise certificate lifecycle management
- Multi-provider certificate orchestration
- Automated renewal workflows

## Automation Examples

### Daily monitoring cron job
```bash
0 9 * * * /path/to/cert-monitor monitor -hosts-file /path/to/hosts.txt -warn-days 30
```

### Pre-commit hook for secret detection
```bash
#!/bin/bash
# .git/hooks/pre-commit
cert-monitor scan -git -path . && echo "✅ No secrets found" || exit 1
```

### Automated certificate renewal
```bash
#!/bin/bash
# Renew expiring certificates
cert-monitor manage -action list | grep "expiring" | while read cert_id; do
  cert-monitor manage -action renew -cert-id "$cert_id"
done
```

## Providers

### Let's Encrypt (Default)
Free, automated certificate authority using the ACME protocol. Best for:
- Personal websites
- Small to medium businesses
- Automated deployments
- Short-lived certificates (90 days)

### DigiCert
Premium commercial CA with advanced features. Best for:
- Enterprise environments
- Extended validation certificates
- Longer validity periods
- Premium support

### Sectigo
Large commercial CA with flexible management. Best for:
- Organizations with many certificates
- Custom certificate workflows
- Integration with existing systems
- Volume licensing

## Supported Platforms

### Web Servers
- **NGINX**: Automated deployment, configuration testing, graceful reload
- **Apache**: Automated deployment, configuration testing, graceful reload

### Load Balancers / ADCs
- **A10 Networks**: aXAPI integration for certificate deployment
- **F5 BIG-IP**: iControl REST API integration

### Cloud Providers
- **AWS**: ACM, ELB, ALB, CloudFront, IAM certificate management
- **Azure**: Key Vault, App Service, Front Door, Application Gateway
- **GCP**: Certificate Manager, Load Balancer, Cloud CDN

### Generic/Custom
- Custom script-based deployment with pre/post hooks
- Flexible configuration for any platform

## Configuration

### YAML Configuration (Recommended)

See `config.example.yaml` for a complete example including:
- Provider configurations (Let's Encrypt, DigiCert, Sectigo)
- High-value certificate definitions
- Deployment configurations for all platforms
- Pre/post-deployment scripts
- Platform-specific settings

### JSON Configuration

Also supports JSON format:

```bash
./cert-monitor config -init -file config.json
```

## Architecture

```
cert-monitor/
├── main.go              # CLI entry point
├── config.go            # Configuration (JSON/YAML support)
├── providers/           # Certificate provider implementations
│   ├── provider.go      # Provider interface
│   ├── letsencrypt/     # Let's Encrypt ACME client
│   ├── digicert/        # DigiCert API client
│   └── sectigo/         # Sectigo API client
├── scanner/             # Security scanning
│   ├── scanner.go       # File system scanner
│   └── git.go           # Git repository scanner
├── dns/                 # DNS security validation
│   └── dns.go           # CAA, TLSA, MTA-STS checking
├── database/            # SQLite certificate tracking
│   └── database.go      # Database schema and operations
├── platforms/           # Deployment platform handlers
│   ├── platform.go      # Platform interface
│   ├── nginx.go         # NGINX deployment
│   ├── apache.go        # Apache deployment
│   ├── a10.go           # A10 Networks ADC
│   ├── f5.go            # F5 BIG-IP
│   ├── cloud.go         # AWS, Azure, GCP
│   └── generic.go       # Custom/generic platforms
├── crypto/              # Certificate operations
│   ├── csr.go           # CSR generation/import
│   └── pkcs12.go        # PKCS12 export/import
└── automation/          # Deployment automation
    └── deployer.go      # Automated deployment orchestration
```

## Security Considerations

- Configuration files contain API credentials - keep them secure (0600 permissions)
- Private keys detected by scanner should be rotated immediately
- Use Let's Encrypt staging environment for testing
- Never commit API keys or certificates to version control
- Regularly scan repositories for accidentally committed secrets

## Dependencies

```
github.com/miekg/dns                      # DNS query and validation
github.com/mattn/go-sqlite3               # SQLite database
gopkg.in/yaml.v3                          # YAML configuration
software.sslmate.com/src/go-pkcs12        # PKCS12 operations
golang.org/x/crypto/acme                  # ACME/Let's Encrypt
```

## Documentation

- See [FEATURES.md](FEATURES.md) for detailed feature documentation
- See [config.example.yaml](config.example.yaml) for configuration examples

## Use Cases

### Enterprise Certificate Management
- Track certificates across multiple departments and cost centers
- Automated renewal and deployment
- Financial reporting for certificate costs
- Owner accountability and support escalation

### DevOps Automation
- Automated certificate deployment to NGINX/Apache clusters
- Integration with CI/CD pipelines
- Pre/post-deployment testing and validation
- Rollback capabilities for failed deployments

### Security & Compliance
- DNS security validation (CAA, TLSA, MTA-STS)
- Prevent accidental secret commits
- Audit trail for all certificate operations
- High-value certificate prioritization

### Multi-Cloud Operations
- Unified certificate management across AWS, Azure, GCP
- Consistent deployment workflows
- Centralized tracking and reporting

## Go Learning Highlights

This project demonstrates:
- **TLS/Crypto**: Working with `crypto/tls`, `crypto/x509`, CSR generation, PKCS12
- **Network programming**: Using `net.Dialer` with timeouts and TLS connections
- **DNS operations**: DNS queries and validation with `github.com/miekg/dns`
- **Database**: SQLite integration with complex schemas and queries
- **HTTP APIs**: RESTful API clients for DigiCert, Sectigo, A10, F5
- **ACME Protocol**: Let's Encrypt integration with `golang.org/x/crypto/acme`
- **File I/O**: Reading configurations (JSON/YAML) and scanning file systems
- **Git integration**: Using `os/exec` to interact with git
- **CLI design**: Multi-command CLI with flag parsing
- **Interface design**: Provider and platform abstractions for multiple implementations
- **Error handling**: Graceful error handling throughout
- **PEM encoding**: Working with PEM-encoded certificates and keys
- **Configuration**: YAML and JSON parsing with struct tags
- **Automation**: Deployment orchestration with pre/post hooks

## License

MIT License - See LICENSE file for details
