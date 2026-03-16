# Certificate Monitor

A comprehensive Go utility for SSL/TLS certificate monitoring, management, and security scanning.

## Features

### 🔍 Certificate Monitoring
- Check certificate expiration for any host
- Monitor multiple hosts from a file
- Configurable warning threshold
- Detailed certificate information (issuer, validity period, etc.)
- Summary report with expiring/expired certificates

### 🔐 Certificate Management
- **Let's Encrypt** integration (ACME protocol) - Default provider
- **DigiCert** API support for enterprise certificates
- **Sectigo** Certificate Manager integration
- Issue, list, revoke, and renew certificates
- Multi-provider support with easy switching

### 🚨 Security Scanning
- Scan local directories for certificates and private keys
- Git repository scanning (current state and history)
- Detect accidentally committed secrets
- Severity-based finding reports
- Support for scanning git commit history

## Installation

```bash
go build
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
- `-file`: Configuration file path (default: `config.json`)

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

## Architecture

```
cert-monitor/
├── main.go              # CLI entry point
├── config.go            # Configuration management
├── providers/           # Certificate provider implementations
│   ├── provider.go      # Provider interface
│   ├── letsencrypt/     # Let's Encrypt ACME client
│   ├── digicert/        # DigiCert API client
│   └── sectigo/         # Sectigo API client
└── scanner/             # Security scanning
    ├── scanner.go       # File system scanner
    └── git.go           # Git repository scanner
```

## Security Considerations

- Configuration files contain API credentials - keep them secure (0600 permissions)
- Private keys detected by scanner should be rotated immediately
- Use Let's Encrypt staging environment for testing
- Never commit API keys or certificates to version control
- Regularly scan repositories for accidentally committed secrets

## Go Learning Highlights

This project demonstrates:
- **TLS/Crypto**: Working with `crypto/tls` and `crypto/x509` for certificate operations
- **Network programming**: Using `net.Dialer` with timeouts and TLS connections
- **HTTP APIs**: RESTful API clients for DigiCert and Sectigo
- **ACME Protocol**: Let's Encrypt integration with `golang.org/x/crypto/acme`
- **File I/O**: Reading configurations and scanning file systems
- **Git integration**: Using `os/exec` to interact with git
- **CLI design**: Multi-command CLI with flag parsing
- **Interface design**: Provider abstraction for multiple implementations
- **Error handling**: Graceful error handling throughout
- **PEM encoding**: Working with PEM-encoded certificates and keys
