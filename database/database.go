package database

import (
	"database/sql"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// DB wraps the SQLite database connection
type DB struct {
	conn *sql.DB
}

// Certificate represents a certificate record in the database
type Certificate struct {
	ID              int64
	CommonName      string
	SANs            string // JSON array of SANs
	Issuer          string
	SerialNumber    string
	NotBefore       time.Time
	NotAfter        time.Time
	Status          string // active, expiring, expired, revoked
	Provider        string // letsencrypt, digicert, sectigo, manual
	ProviderCertID  string
	CertPath        string
	KeyPath         string
	ChainPath       string
	DeploymentID    int64  // Foreign key to deployments table
	// Metadata fields
	Owner           string  // Certificate owner/responsible party
	OwnerEmail      string  // Owner's email
	Department      string  // Department/team
	CostCenter      string  // Cost center for billing
	Price           float64 // Certificate price/cost
	RenewalPrice    float64 // Renewal price
	Vendor          string  // Certificate vendor
	PurchaseOrder   string  // PO number
	SupportEmail    string  // Support contact email
	SupportPhone    string  // Support phone number
	Notes           string  // Additional notes
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// Deployment represents a certificate deployment configuration
type Deployment struct {
	ID              int64
	Name            string
	Platform        string // apache, nginx, a10, f5, aws, azure, gcp, generic
	CertPath        string
	KeyPath         string
	ChainPath       string
	RestartCommand  string
	PreDeployScript string
	PostDeployScript string
	Config          string // JSON config for platform-specific settings
	Enabled         bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// DeploymentHistory tracks deployment actions
type DeploymentHistory struct {
	ID           int64
	DeploymentID int64
	CertificateID int64
	Action       string // deploy, rollback, test
	Status       string // success, failed, pending
	Output       string
	Error        string
	ExecutedAt   time.Time
}

// HighValueCert represents a high-priority certificate configuration
type HighValueCert struct {
	ID              int64
	Name            string
	CommonName      string
	SANs            string // JSON array
	CertificateID   int64  // Current certificate
	DeploymentID    int64
	Provider        string
	AutoRenew       bool
	RenewDaysBefore int
	AlertEmail      string
	Priority        int // 1-10, 10 being highest
	Tags            string // JSON array
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// DNSRecord tracks DNS security records
type DNSRecord struct {
	ID          int64
	Domain      string
	RecordType  string // CAA, TLSA, MTA-STS
	RecordValue string
	LastChecked time.Time
	Status      string // valid, invalid, missing
	Error       string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NewDB creates a new database connection
func NewDB(dbPath string) (*DB, error) {
	conn, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Enable foreign keys
	if _, err := conn.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return nil, fmt.Errorf("failed to enable foreign keys: %w", err)
	}

	db := &DB{conn: conn}

	// Initialize schema
	if err := db.InitSchema(); err != nil {
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	return db, nil
}

// InitSchema creates the database schema
func (db *DB) InitSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS certificates (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		common_name TEXT NOT NULL,
		sans TEXT, -- JSON array
		issuer TEXT,
		serial_number TEXT,
		not_before DATETIME,
		not_after DATETIME,
		status TEXT DEFAULT 'active',
		provider TEXT,
		provider_cert_id TEXT,
		cert_path TEXT,
		key_path TEXT,
		chain_path TEXT,
		deployment_id INTEGER,
		-- Metadata fields
		owner TEXT,
		owner_email TEXT,
		department TEXT,
		cost_center TEXT,
		price REAL DEFAULT 0,
		renewal_price REAL DEFAULT 0,
		vendor TEXT,
		purchase_order TEXT,
		support_email TEXT,
		support_phone TEXT,
		notes TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (deployment_id) REFERENCES deployments(id)
	);

	CREATE TABLE IF NOT EXISTS deployments (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		platform TEXT NOT NULL,
		cert_path TEXT NOT NULL,
		key_path TEXT NOT NULL,
		chain_path TEXT,
		restart_command TEXT,
		pre_deploy_script TEXT,
		post_deploy_script TEXT,
		config TEXT, -- JSON
		enabled BOOLEAN DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS deployment_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		deployment_id INTEGER NOT NULL,
		certificate_id INTEGER,
		action TEXT NOT NULL,
		status TEXT NOT NULL,
		output TEXT,
		error TEXT,
		executed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (deployment_id) REFERENCES deployments(id),
		FOREIGN KEY (certificate_id) REFERENCES certificates(id)
	);

	CREATE TABLE IF NOT EXISTS high_value_certs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		common_name TEXT NOT NULL,
		sans TEXT, -- JSON array
		certificate_id INTEGER,
		deployment_id INTEGER,
		provider TEXT,
		auto_renew BOOLEAN DEFAULT 1,
		renew_days_before INTEGER DEFAULT 30,
		alert_email TEXT,
		priority INTEGER DEFAULT 5,
		tags TEXT, -- JSON array
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (certificate_id) REFERENCES certificates(id),
		FOREIGN KEY (deployment_id) REFERENCES deployments(id)
	);

	CREATE TABLE IF NOT EXISTS dns_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT NOT NULL,
		record_type TEXT NOT NULL,
		record_value TEXT,
		last_checked DATETIME,
		status TEXT,
		error TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(domain, record_type)
	);

	-- Indexes for performance
	CREATE INDEX IF NOT EXISTS idx_certs_common_name ON certificates(common_name);
	CREATE INDEX IF NOT EXISTS idx_certs_not_after ON certificates(not_after);
	CREATE INDEX IF NOT EXISTS idx_certs_status ON certificates(status);
	CREATE INDEX IF NOT EXISTS idx_certs_owner ON certificates(owner);
	CREATE INDEX IF NOT EXISTS idx_certs_department ON certificates(department);
	CREATE INDEX IF NOT EXISTS idx_certs_cost_center ON certificates(cost_center);
	CREATE INDEX IF NOT EXISTS idx_deployments_platform ON deployments(platform);
	CREATE INDEX IF NOT EXISTS idx_high_value_priority ON high_value_certs(priority DESC);
	CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_records(domain);
	`

	_, err := db.conn.Exec(schema)
	return err
}

// SaveCertificate saves a certificate to the database
func (db *DB) SaveCertificate(cert *Certificate) error {
	cert.UpdatedAt = time.Now()
	if cert.ID == 0 {
		cert.CreatedAt = time.Now()
		result, err := db.conn.Exec(`
			INSERT INTO certificates (common_name, sans, issuer, serial_number, not_before, not_after,
				status, provider, provider_cert_id, cert_path, key_path, chain_path, deployment_id,
				owner, owner_email, department, cost_center, price, renewal_price, vendor,
				purchase_order, support_email, support_phone, notes, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cert.CommonName, cert.SANs, cert.Issuer, cert.SerialNumber, cert.NotBefore, cert.NotAfter,
			cert.Status, cert.Provider, cert.ProviderCertID, cert.CertPath, cert.KeyPath, cert.ChainPath,
			cert.DeploymentID, cert.Owner, cert.OwnerEmail, cert.Department, cert.CostCenter,
			cert.Price, cert.RenewalPrice, cert.Vendor, cert.PurchaseOrder, cert.SupportEmail,
			cert.SupportPhone, cert.Notes, cert.CreatedAt, cert.UpdatedAt)
		if err != nil {
			return err
		}
		cert.ID, _ = result.LastInsertId()
	} else {
		_, err := db.conn.Exec(`
			UPDATE certificates SET common_name=?, sans=?, issuer=?, serial_number=?, not_before=?,
				not_after=?, status=?, provider=?, provider_cert_id=?, cert_path=?, key_path=?,
				chain_path=?, deployment_id=?, owner=?, owner_email=?, department=?, cost_center=?,
				price=?, renewal_price=?, vendor=?, purchase_order=?, support_email=?, support_phone=?,
				notes=?, updated_at=?
			WHERE id=?`,
			cert.CommonName, cert.SANs, cert.Issuer, cert.SerialNumber, cert.NotBefore, cert.NotAfter,
			cert.Status, cert.Provider, cert.ProviderCertID, cert.CertPath, cert.KeyPath, cert.ChainPath,
			cert.DeploymentID, cert.Owner, cert.OwnerEmail, cert.Department, cert.CostCenter,
			cert.Price, cert.RenewalPrice, cert.Vendor, cert.PurchaseOrder, cert.SupportEmail,
			cert.SupportPhone, cert.Notes, cert.UpdatedAt, cert.ID)
		return err
	}
	return nil
}

// SaveDeployment saves a deployment configuration
func (db *DB) SaveDeployment(dep *Deployment) error {
	dep.UpdatedAt = time.Now()
	if dep.ID == 0 {
		dep.CreatedAt = time.Now()
		result, err := db.conn.Exec(`
			INSERT INTO deployments (name, platform, cert_path, key_path, chain_path, restart_command,
				pre_deploy_script, post_deploy_script, config, enabled, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			dep.Name, dep.Platform, dep.CertPath, dep.KeyPath, dep.ChainPath, dep.RestartCommand,
			dep.PreDeployScript, dep.PostDeployScript, dep.Config, dep.Enabled, dep.CreatedAt, dep.UpdatedAt)
		if err != nil {
			return err
		}
		dep.ID, _ = result.LastInsertId()
	} else {
		_, err := db.conn.Exec(`
			UPDATE deployments SET name=?, platform=?, cert_path=?, key_path=?, chain_path=?,
				restart_command=?, pre_deploy_script=?, post_deploy_script=?, config=?, enabled=?,
				updated_at=?
			WHERE id=?`,
			dep.Name, dep.Platform, dep.CertPath, dep.KeyPath, dep.ChainPath, dep.RestartCommand,
			dep.PreDeployScript, dep.PostDeployScript, dep.Config, dep.Enabled, dep.UpdatedAt, dep.ID)
		return err
	}
	return nil
}

// SaveHighValueCert saves a high-value cert configuration
func (db *DB) SaveHighValueCert(hvc *HighValueCert) error {
	hvc.UpdatedAt = time.Now()
	if hvc.ID == 0 {
		hvc.CreatedAt = time.Now()
		result, err := db.conn.Exec(`
			INSERT INTO high_value_certs (name, common_name, sans, certificate_id, deployment_id,
				provider, auto_renew, renew_days_before, alert_email, priority, tags, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			hvc.Name, hvc.CommonName, hvc.SANs, hvc.CertificateID, hvc.DeploymentID, hvc.Provider,
			hvc.AutoRenew, hvc.RenewDaysBefore, hvc.AlertEmail, hvc.Priority, hvc.Tags,
			hvc.CreatedAt, hvc.UpdatedAt)
		if err != nil {
			return err
		}
		hvc.ID, _ = result.LastInsertId()
	} else {
		_, err := db.conn.Exec(`
			UPDATE high_value_certs SET name=?, common_name=?, sans=?, certificate_id=?, deployment_id=?,
				provider=?, auto_renew=?, renew_days_before=?, alert_email=?, priority=?, tags=?, updated_at=?
			WHERE id=?`,
			hvc.Name, hvc.CommonName, hvc.SANs, hvc.CertificateID, hvc.DeploymentID, hvc.Provider,
			hvc.AutoRenew, hvc.RenewDaysBefore, hvc.AlertEmail, hvc.Priority, hvc.Tags,
			hvc.UpdatedAt, hvc.ID)
		return err
	}
	return nil
}

// GetExpiringCertificates returns certificates expiring within the given number of days
func (db *DB) GetExpiringCertificates(days int) ([]*Certificate, error) {
	cutoff := time.Now().AddDate(0, 0, days)
	rows, err := db.conn.Query(`
		SELECT id, common_name, sans, issuer, serial_number, not_before, not_after, status,
			provider, provider_cert_id, cert_path, key_path, chain_path, deployment_id,
			owner, owner_email, department, cost_center, price, renewal_price, vendor,
			purchase_order, support_email, support_phone, notes, created_at, updated_at
		FROM certificates
		WHERE not_after <= ? AND status = 'active'
		ORDER BY not_after ASC`,
		cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var certs []*Certificate
	for rows.Next() {
		cert := &Certificate{}
		err := rows.Scan(&cert.ID, &cert.CommonName, &cert.SANs, &cert.Issuer, &cert.SerialNumber,
			&cert.NotBefore, &cert.NotAfter, &cert.Status, &cert.Provider, &cert.ProviderCertID,
			&cert.CertPath, &cert.KeyPath, &cert.ChainPath, &cert.DeploymentID,
			&cert.Owner, &cert.OwnerEmail, &cert.Department, &cert.CostCenter,
			&cert.Price, &cert.RenewalPrice, &cert.Vendor, &cert.PurchaseOrder,
			&cert.SupportEmail, &cert.SupportPhone, &cert.Notes,
			&cert.CreatedAt, &cert.UpdatedAt)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// Close closes the database connection
func (db *DB) Close() error {
	return db.conn.Close()
}
