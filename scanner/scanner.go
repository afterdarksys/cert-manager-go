package scanner

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Finding represents a detected certificate or private key
type Finding struct {
	FilePath    string
	Type        string // "certificate", "private_key", "public_key"
	LineNumber  int
	Content     string
	Details     string
	Severity    string // "high", "medium", "low"
	IsExpired   bool
	ExpiryDate  string
}

// Scanner scans files for certificates and private keys
type Scanner struct {
	skipPatterns []*regexp.Regexp
	verbose      bool
}

// NewScanner creates a new scanner
func NewScanner(verbose bool) *Scanner {
	return &Scanner{
		skipPatterns: []*regexp.Regexp{
			regexp.MustCompile(`\.git/`),
			regexp.MustCompile(`node_modules/`),
			regexp.MustCompile(`vendor/`),
			regexp.MustCompile(`\.min\.js$`),
			regexp.MustCompile(`\.map$`),
		},
		verbose: verbose,
	}
}

// ScanDirectory scans a directory for certificates and private keys
func (s *Scanner) ScanDirectory(dirPath string) ([]Finding, error) {
	var findings []Finding

	err := filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip directories and files we don't want to scan
		if info.IsDir() || s.shouldSkip(path) {
			if info.IsDir() && s.shouldSkip(path) {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip large files (> 10MB)
		if info.Size() > 10*1024*1024 {
			return nil
		}

		// Scan the file
		fileFindings, err := s.ScanFile(path)
		if err != nil {
			// Log error but continue
			if s.verbose {
				fmt.Fprintf(os.Stderr, "Warning: failed to scan %s: %v\n", path, err)
			}
			return nil
		}

		findings = append(findings, fileFindings...)
		return nil
	})

	return findings, err
}

// ScanFile scans a single file for certificates and private keys
func (s *Scanner) ScanFile(filePath string) ([]Finding, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var findings []Finding
	scanner := bufio.NewScanner(file)
	lineNumber := 0
	inPEM := false
	pemLines := []string{}
	pemStartLine := 0

	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()

		// Detect PEM block start
		if strings.Contains(line, "-----BEGIN") {
			inPEM = true
			pemStartLine = lineNumber
			pemLines = []string{line}
			continue
		}

		// Collect PEM lines
		if inPEM {
			pemLines = append(pemLines, line)

			// Detect PEM block end
			if strings.Contains(line, "-----END") {
				inPEM = false
				pemContent := strings.Join(pemLines, "\n")

				// Analyze the PEM block
				finding := s.analyzePEM(filePath, pemStartLine, pemContent)
				if finding != nil {
					findings = append(findings, *finding)
				}

				pemLines = []string{}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return findings, err
	}

	return findings, nil
}

// analyzePEM analyzes a PEM block and creates a finding
func (s *Scanner) analyzePEM(filePath string, lineNumber int, pemContent string) *Finding {
	block, _ := pem.Decode([]byte(pemContent))
	if block == nil {
		return nil
	}

	finding := &Finding{
		FilePath:   filePath,
		LineNumber: lineNumber,
		Content:    pemContent,
	}

	// Determine the type of PEM block
	blockType := strings.ToUpper(block.Type)

	if strings.Contains(blockType, "PRIVATE KEY") {
		finding.Type = "private_key"
		finding.Severity = "high"
		finding.Details = fmt.Sprintf("Private key found: %s", block.Type)

		// Try to get more details about the key
		if strings.Contains(blockType, "RSA") {
			finding.Details += " (RSA)"
		} else if strings.Contains(blockType, "EC") {
			finding.Details += " (EC)"
		} else if strings.Contains(blockType, "DSA") {
			finding.Details += " (DSA)"
		}

	} else if strings.Contains(blockType, "PUBLIC KEY") {
		finding.Type = "public_key"
		finding.Severity = "low"
		finding.Details = fmt.Sprintf("Public key found: %s", block.Type)

	} else if strings.Contains(blockType, "CERTIFICATE") {
		finding.Type = "certificate"
		finding.Severity = "medium"

		// Try to parse the certificate for more details
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			finding.Details = fmt.Sprintf("Certificate: CN=%s, Issuer=%s, Expires=%s",
				cert.Subject.CommonName,
				cert.Issuer.CommonName,
				cert.NotAfter.Format("2006-01-02"))

			// Check if expired
			if cert.NotAfter.Before(cert.NotAfter) {
				finding.IsExpired = true
				finding.Severity = "high"
			}
			finding.ExpiryDate = cert.NotAfter.Format("2006-01-02")
		} else {
			finding.Details = fmt.Sprintf("Certificate found (parsing failed: %v)", err)
		}
	} else {
		// Other PEM types
		finding.Type = "other"
		finding.Severity = "low"
		finding.Details = fmt.Sprintf("PEM block found: %s", block.Type)
		return nil // Skip other types for now
	}

	return finding
}

// shouldSkip checks if a path should be skipped
func (s *Scanner) shouldSkip(path string) bool {
	for _, pattern := range s.skipPatterns {
		if pattern.MatchString(path) {
			return true
		}
	}
	return false
}

// ScanGitHistory scans git history for certificates and private keys
func (s *Scanner) ScanGitHistory(repoPath string, commits int) ([]Finding, error) {
	// This would require git integration
	// For now, return a placeholder
	return nil, fmt.Errorf("git history scanning not yet implemented")
}
