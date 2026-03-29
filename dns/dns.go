package dns

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// DNSSecurityChecker provides DNS-based security checks for certificates
type DNSSecurityChecker struct {
	resolver *net.Resolver
}

// NewDNSSecurityChecker creates a new DNS security checker
func NewDNSSecurityChecker() *DNSSecurityChecker {
	return &DNSSecurityChecker{
		resolver: &net.Resolver{
			PreferGo: true,
		},
	}
}

// CAARecord represents a CAA DNS record
type CAARecord struct {
	Tag   string // issue, issuewild, iodef
	Value string
	Flags int
}

// TLSARecord represents a TLSA (DANE) DNS record
type TLSARecord struct {
	Usage        uint8  // 0=PKIX-TA, 1=PKIX-EE, 2=DANE-TA, 3=DANE-EE
	Selector     uint8  // 0=Full cert, 1=SubjectPublicKeyInfo
	MatchingType uint8  // 0=Full, 1=SHA-256, 2=SHA-512
	Certificate  string // Hex-encoded certificate or hash
}

// MTASTSPolicy represents an MTA-STS policy
type MTASTSPolicy struct {
	Version string
	Mode    string   // testing, enforce, none
	MX      []string
	MaxAge  int
}

// SecurityCheckResult contains all DNS security check results
type SecurityCheckResult struct {
	Domain   string
	CAA      CAACheckResult
	TLSA     TLSACheckResult
	MTASTS   MTASTSCheckResult
	HasIssues bool
}

// CAACheckResult contains CAA check results
type CAACheckResult struct {
	Supported      bool
	Records        []CAARecord
	AllowsIssuance bool
	AllowedIssuers []string
	Error          string
}

// TLSACheckResult contains TLSA/DANE check results
type TLSACheckResult struct {
	Supported bool
	Records   []TLSARecord
	Matches   bool
	Error     string
}

// MTASTSCheckResult contains MTA-STS check results
type MTASTSCheckResult struct {
	Supported bool
	Policy    *MTASTSPolicy
	Error     string
}

// CheckCAA checks Certificate Authority Authorization records
func (c *DNSSecurityChecker) CheckCAA(domain string) CAACheckResult {
	result := CAACheckResult{
		AllowedIssuers: []string{},
	}

	// Query CAA records
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeCAA)

	client := new(dns.Client)
	in, _, err := client.Exchange(msg, "8.8.8.8:53")
	if err != nil {
		result.Error = fmt.Sprintf("DNS query failed: %v", err)
		return result
	}

	// Parse CAA records
	for _, rr := range in.Answer {
		if caa, ok := rr.(*dns.CAA); ok {
			result.Supported = true
			record := CAARecord{
				Tag:   caa.Tag,
				Value: caa.Value,
				Flags: int(caa.Flag),
			}
			result.Records = append(result.Records, record)

			// Track allowed issuers
			if caa.Tag == "issue" || caa.Tag == "issuewild" {
				if caa.Value != ";" { // ";" means no issuance allowed
					result.AllowedIssuers = append(result.AllowedIssuers, caa.Value)
					result.AllowsIssuance = true
				}
			}
		}
	}

	return result
}

// CheckTLSA checks TLSA (DANE) records for a given port
func (c *DNSSecurityChecker) CheckTLSA(domain string, port int, cert *x509.Certificate) TLSACheckResult {
	result := TLSACheckResult{}

	// Construct TLSA query name: _port._tcp.domain
	tlsaName := fmt.Sprintf("_%d._tcp.%s", port, domain)

	// Query TLSA records
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(tlsaName), dns.TypeTLSA)

	client := new(dns.Client)
	in, _, err := client.Exchange(msg, "8.8.8.8:53")
	if err != nil {
		result.Error = fmt.Sprintf("DNS query failed: %v", err)
		return result
	}

	// Parse TLSA records
	for _, rr := range in.Answer {
		if tlsa, ok := rr.(*dns.TLSA); ok {
			result.Supported = true
			record := TLSARecord{
				Usage:        tlsa.Usage,
				Selector:     tlsa.Selector,
				MatchingType: tlsa.MatchingType,
				Certificate:  hex.EncodeToString(tlsa.Certificate),
			}
			result.Records = append(result.Records, record)

			// Verify certificate match if cert provided
			if cert != nil {
				if c.verifyTLSAMatch(cert, record) {
					result.Matches = true
				}
			}
		}
	}

	return result
}

// verifyTLSAMatch verifies if certificate matches TLSA record
func (c *DNSSecurityChecker) verifyTLSAMatch(cert *x509.Certificate, record TLSARecord) bool {
	var data []byte

	// Select data based on selector
	switch record.Selector {
	case 0: // Full certificate
		data = cert.Raw
	case 1: // SubjectPublicKeyInfo
		data = cert.RawSubjectPublicKeyInfo
	default:
		return false
	}

	// Compute hash based on matching type
	var hash string
	switch record.MatchingType {
	case 0: // Full data
		hash = hex.EncodeToString(data)
	case 1: // SHA-256
		h := sha256.Sum256(data)
		hash = hex.EncodeToString(h[:])
	case 2: // SHA-512
		h := sha512.Sum512(data)
		hash = hex.EncodeToString(h[:])
	default:
		return false
	}

	return strings.EqualFold(hash, record.Certificate)
}

// CheckMTASTS checks MTA-STS policy for mail security
func (c *DNSSecurityChecker) CheckMTASTS(domain string) MTASTSCheckResult {
	result := MTASTSCheckResult{}

	// Query _mta-sts TXT record
	txtRecords, err := c.resolver.LookupTXT(nil, fmt.Sprintf("_mta-sts.%s", domain))
	if err != nil {
		result.Error = fmt.Sprintf("DNS lookup failed: %v", err)
		return result
	}

	// Check for MTA-STS record
	for _, txt := range txtRecords {
		if strings.HasPrefix(txt, "v=STSv1") {
			result.Supported = true
			// Note: Full policy would be fetched from https://mta-sts.domain/.well-known/mta-sts.txt
			// For now, just indicate presence
			result.Policy = &MTASTSPolicy{
				Version: "STSv1",
				Mode:    "unknown (fetch policy file for details)",
			}
			break
		}
	}

	return result
}

// CheckAll performs all DNS security checks
func (c *DNSSecurityChecker) CheckAll(domain string, port int, cert *x509.Certificate) SecurityCheckResult {
	result := SecurityCheckResult{
		Domain: domain,
	}

	result.CAA = c.CheckCAA(domain)
	result.TLSA = c.CheckTLSA(domain, port, cert)
	result.MTASTS = c.CheckMTASTS(domain)

	// Determine if there are issues
	result.HasIssues = result.CAA.Error != "" ||
		result.TLSA.Error != "" ||
		result.MTASTS.Error != "" ||
		(!result.CAA.AllowsIssuance && result.CAA.Supported) ||
		(result.TLSA.Supported && !result.TLSA.Matches && cert != nil)

	return result
}
