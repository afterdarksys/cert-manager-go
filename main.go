package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"cert-monitor/providers"
	"cert-monitor/providers/digicert"
	"cert-monitor/providers/letsencrypt"
	"cert-monitor/providers/sectigo"
	"cert-monitor/scanner"
)

type CertInfo struct {
	Host       string
	CommonName string
	Issuer     string
	NotBefore  time.Time
	NotAfter   time.Time
	DaysLeft   int
	IsValid    bool
	Error      string
}

func main() {
	// Subcommands
	monitorCmd := flag.NewFlagSet("monitor", flag.ExitOnError)
	scanCmd := flag.NewFlagSet("scan", flag.ExitOnError)
	manageCmd := flag.NewFlagSet("manage", flag.ExitOnError)
	configCmd := flag.NewFlagSet("config", flag.ExitOnError)

	// Monitor flags
	monitorHost := monitorCmd.String("host", "", "Host to check (e.g., google.com)")
	monitorPort := monitorCmd.Int("port", 443, "Port to connect to")
	monitorHostsFile := monitorCmd.String("hosts-file", "", "File containing list of hosts (one per line)")
	monitorWarnDays := monitorCmd.Int("warn-days", 30, "Warn if certificate expires within this many days")

	// Scan flags
	scanPath := scanCmd.String("path", ".", "Path to scan for certificates and private keys")
	scanGit := scanCmd.Bool("git", false, "Scan git repository")
	scanHistory := scanCmd.Bool("history", false, "Scan git history (requires --git)")
	scanCommits := scanCmd.Int("commits", 100, "Number of commits to scan in history")
	scanVerbose := scanCmd.Bool("verbose", false, "Verbose output")

	// Manage flags
	manageAction := manageCmd.String("action", "", "Action: issue, list, revoke, renew")
	manageProvider := manageCmd.String("provider", "", "Provider: letsencrypt, digicert, sectigo")
	manageConfig := manageCmd.String("config", "config.json", "Configuration file")
	manageDomain := manageCmd.String("domain", "", "Domain name for certificate")
	manageCertID := manageCmd.String("cert-id", "", "Certificate ID for revoke/renew")

	// Config flags
	configInit := configCmd.Bool("init", false, "Initialize example configuration file")
	configFile := configCmd.String("file", "config.json", "Configuration file path")

	// Show usage if no command provided
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	// Parse subcommand
	switch os.Args[1] {
	case "monitor":
		monitorCmd.Parse(os.Args[2:])
		runMonitor(*monitorHost, *monitorPort, *monitorHostsFile, *monitorWarnDays)

	case "scan":
		scanCmd.Parse(os.Args[2:])
		runScan(*scanPath, *scanGit, *scanHistory, *scanCommits, *scanVerbose)

	case "manage":
		manageCmd.Parse(os.Args[2:])
		runManage(*manageAction, *manageProvider, *manageConfig, *manageDomain, *manageCertID)

	case "config":
		configCmd.Parse(os.Args[2:])
		runConfig(*configInit, *configFile)

	default:
		fmt.Printf("Unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("🔐 Certificate Monitor")
	fmt.Println("\nUsage: cert-monitor <command> [options]")
	fmt.Println("\nCommands:")
	fmt.Println("  monitor   Monitor SSL/TLS certificates on remote hosts")
	fmt.Println("  scan      Scan local files and git repos for certificates/keys")
	fmt.Println("  manage    Manage certificates via APIs (Let's Encrypt, DigiCert, Sectigo)")
	fmt.Println("  config    Manage configuration")
	fmt.Println("\nRun 'cert-monitor <command> -h' for command-specific help")
}

func runMonitor(host string, port int, hostsFile string, warnDays int) {
	if host == "" && hostsFile == "" {
		fmt.Fprintln(os.Stderr, "Error: Must provide either -host or -hosts-file")
		os.Exit(1)
	}

	var hosts []string
	if hostsFile != "" {
		var err error
		hosts, err = readHostsFile(hostsFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading hosts file: %v\n", err)
			os.Exit(1)
		}
	} else {
		hosts = []string{host}
	}

	fmt.Println("🔐 Certificate Monitor")
	fmt.Println(strings.Repeat("=", 80))
	fmt.Println()

	expiringSoon := []CertInfo{}
	expired := []CertInfo{}
	healthy := []CertInfo{}

	for _, h := range hosts {
		info := checkCertificate(h, port)

		if info.Error != "" {
			fmt.Printf("❌ %s\n", info.Host)
			fmt.Printf("   Error: %s\n\n", info.Error)
			continue
		}

		fmt.Printf("📜 %s\n", info.Host)
		fmt.Printf("   Common Name: %s\n", info.CommonName)
		fmt.Printf("   Issuer: %s\n", info.Issuer)
		fmt.Printf("   Valid From: %s\n", info.NotBefore.Format("2006-01-02 15:04:05"))
		fmt.Printf("   Valid Until: %s\n", info.NotAfter.Format("2006-01-02 15:04:05"))

		if info.DaysLeft < 0 {
			fmt.Printf("   Status: ⛔️ EXPIRED (%d days ago)\n", -info.DaysLeft)
			expired = append(expired, info)
		} else if info.DaysLeft <= warnDays {
			fmt.Printf("   Status: ⚠️  EXPIRING SOON (%d days left)\n", info.DaysLeft)
			expiringSoon = append(expiringSoon, info)
		} else {
			fmt.Printf("   Status: ✅ Valid (%d days left)\n", info.DaysLeft)
			healthy = append(healthy, info)
		}
		fmt.Println()
	}

	// Summary
	fmt.Println(strings.Repeat("=", 80))
	fmt.Printf("Summary: %d healthy, %d expiring soon, %d expired\n",
		len(healthy), len(expiringSoon), len(expired))

	if len(expiringSoon) > 0 {
		fmt.Printf("\n⚠️  Certificates expiring within %d days:\n", warnDays)
		for _, cert := range expiringSoon {
			fmt.Printf("   - %s (%d days)\n", cert.Host, cert.DaysLeft)
		}
	}

	if len(expired) > 0 {
		fmt.Println("\n⛔️ Expired certificates:")
		for _, cert := range expired {
			fmt.Printf("   - %s (expired %d days ago)\n", cert.Host, -cert.DaysLeft)
		}
	}
}

func runScan(path string, isGit bool, scanHistory bool, maxCommits int, verbose bool) {
	fmt.Println("🔍 Certificate & Key Scanner")
	fmt.Println(strings.Repeat("=", 80))
	fmt.Println()

	var findings []scanner.Finding
	var err error

	if isGit {
		gitScanner := scanner.NewGitScanner(verbose)

		if scanHistory {
			fmt.Printf("Scanning git history (last %d commits)...\n\n", maxCommits)
			findings, err = gitScanner.ScanHistory(path, maxCommits)
		} else {
			fmt.Println("Scanning git repository...")
			findings, err = gitScanner.ScanRepository(path)
		}
	} else {
		fmt.Printf("Scanning directory: %s\n\n", path)
		s := scanner.NewScanner(verbose)
		findings, err = s.ScanDirectory(path)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error during scan: %v\n", err)
		os.Exit(1)
	}

	// Group findings by severity
	high := []scanner.Finding{}
	medium := []scanner.Finding{}
	low := []scanner.Finding{}

	for _, f := range findings {
		switch f.Severity {
		case "high":
			high = append(high, f)
		case "medium":
			medium = append(medium, f)
		case "low":
			low = append(low, f)
		}
	}

	// Print findings
	if len(high) > 0 {
		fmt.Println("🔴 HIGH SEVERITY:")
		for _, f := range high {
			fmt.Printf("   %s:%d\n", f.FilePath, f.LineNumber)
			fmt.Printf("   Type: %s\n", f.Type)
			fmt.Printf("   Details: %s\n\n", f.Details)
		}
	}

	if len(medium) > 0 {
		fmt.Println("🟡 MEDIUM SEVERITY:")
		for _, f := range medium {
			fmt.Printf("   %s:%d\n", f.FilePath, f.LineNumber)
			fmt.Printf("   Type: %s\n", f.Type)
			fmt.Printf("   Details: %s\n\n", f.Details)
		}
	}

	if len(low) > 0 && verbose {
		fmt.Println("🟢 LOW SEVERITY:")
		for _, f := range low {
			fmt.Printf("   %s:%d\n", f.FilePath, f.LineNumber)
			fmt.Printf("   Type: %s\n", f.Type)
			fmt.Printf("   Details: %s\n\n", f.Details)
		}
	}

	// Summary
	fmt.Println(strings.Repeat("=", 80))
	fmt.Printf("Summary: %d high, %d medium, %d low\n", len(high), len(medium), len(low))

	if len(high) > 0 {
		fmt.Println("\n⚠️  WARNING: Private keys found! These should not be committed to version control.")
	}
}

func runManage(action, providerName, configFile, domain, certID string) {
	if action == "" {
		fmt.Fprintln(os.Stderr, "Error: -action is required")
		os.Exit(1)
	}

	// Load configuration
	config, err := LoadConfig(configFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		fmt.Println("Tip: Run 'cert-monitor config -init' to create an example config file")
		os.Exit(1)
	}

	// Determine provider
	if providerName == "" {
		providerName = config.DefaultProvider
	}

	// Create provider
	var provider providers.Provider

	switch providerName {
	case "letsencrypt":
		provider, err = letsencrypt.NewProvider(
			config.LetsEncrypt.Email,
			config.LetsEncrypt.DirectoryURL,
			config.LetsEncrypt.AccountKeyPath,
		)
	case "digicert":
		provider = digicert.NewProvider(
			config.DigiCert.APIKey,
			config.DigiCert.BaseURL,
			config.DigiCert.Organization,
		)
	case "sectigo":
		provider = sectigo.NewProvider(
			config.Sectigo.Username,
			config.Sectigo.Password,
			config.Sectigo.CustomerURI,
			config.Sectigo.BaseURL,
			config.Sectigo.OrgID,
		)
	default:
		fmt.Fprintf(os.Stderr, "Unknown provider: %s\n", providerName)
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating provider: %v\n", err)
		os.Exit(1)
	}

	// Validate provider configuration
	if err := provider.ValidateConfig(); err != nil {
		fmt.Fprintf(os.Stderr, "Provider configuration error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("🔐 Certificate Management (%s)\n", provider.GetName())
	fmt.Println(strings.Repeat("=", 80))
	fmt.Println()

	// Execute action
	switch action {
	case "list":
		certs, err := provider.ListCertificates()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error listing certificates: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Found %d certificates:\n\n", len(certs))
		for _, cert := range certs {
			fmt.Printf("ID: %s\n", cert.ID)
			fmt.Printf("Common Name: %s\n", cert.CommonName)
			fmt.Printf("Status: %s\n", cert.Status)
			if !cert.NotAfter.IsZero() {
				fmt.Printf("Expires: %s\n", cert.NotAfter.Format("2006-01-02"))
			}
			fmt.Println()
		}

	case "issue":
		if domain == "" {
			fmt.Fprintln(os.Stderr, "Error: -domain is required for issue action")
			os.Exit(1)
		}

		fmt.Printf("Issuing certificate for %s...\n", domain)
		cert, err := provider.IssueCertificate(providers.CertificateRequest{
			CommonName:   domain,
			ValidityDays: 365,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error issuing certificate: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("Certificate issued successfully!")
		fmt.Printf("ID: %s\n", cert.ID)
		fmt.Printf("Status: %s\n", cert.Status)

	case "revoke":
		if certID == "" {
			fmt.Fprintln(os.Stderr, "Error: -cert-id is required for revoke action")
			os.Exit(1)
		}

		fmt.Printf("Revoking certificate %s...\n", certID)
		if err := provider.RevokeCertificate(certID, "User requested revocation"); err != nil {
			fmt.Fprintf(os.Stderr, "Error revoking certificate: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("Certificate revoked successfully!")

	case "renew":
		if certID == "" {
			fmt.Fprintln(os.Stderr, "Error: -cert-id is required for renew action")
			os.Exit(1)
		}

		fmt.Printf("Renewing certificate %s...\n", certID)
		cert, err := provider.RenewCertificate(certID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error renewing certificate: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("Certificate renewed successfully!")
		fmt.Printf("New ID: %s\n", cert.ID)

	default:
		fmt.Fprintf(os.Stderr, "Unknown action: %s\n", action)
		os.Exit(1)
	}
}

func runConfig(init bool, configFile string) {
	if init {
		fmt.Printf("Creating example configuration file: %s\n", configFile)
		if err := CreateExampleConfig(configFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error creating config: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("✅ Configuration file created successfully!")
		fmt.Println("\nPlease edit the file and add your API credentials.")
	} else {
		fmt.Println("Config command requires -init flag")
		os.Exit(1)
	}
}

func checkCertificate(host string, port int) CertInfo {
	info := CertInfo{
		Host: host,
	}

	// Add default port if not specified
	addr := host
	if !strings.Contains(host, ":") {
		addr = fmt.Sprintf("%s:%d", host, port)
	}

	// Configure TLS to skip verification initially (we'll check manually)
	conf := &tls.Config{
		InsecureSkipVerify: true,
	}

	// Set connection timeout
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", addr, conf)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		info.Error = "No certificates found"
		return info
	}

	// Get the first certificate (leaf certificate)
	cert := certs[0]

	info.CommonName = cert.Subject.CommonName
	info.Issuer = cert.Issuer.CommonName
	info.NotBefore = cert.NotBefore
	info.NotAfter = cert.NotAfter
	
	now := time.Now()
	if now.Before(cert.NotBefore) {
		info.IsValid = false
		info.Error = "Certificate not yet valid"
	} else if now.After(cert.NotAfter) {
		info.IsValid = false
		info.DaysLeft = -int(now.Sub(cert.NotAfter).Hours() / 24)
	} else {
		info.IsValid = true
		info.DaysLeft = int(cert.NotAfter.Sub(now).Hours() / 24)
	}

	return info
}

func readHostsFile(filename string) ([]string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(data), "\n")
	hosts := []string{}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hosts = append(hosts, line)
	}

	return hosts, nil
}
