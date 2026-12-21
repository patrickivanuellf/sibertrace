// Package models menyimpan struktur data hasil analisis SiberTrace.
package models

import "time"

// Severity menyatakan tingkat keparahan sebuah temuan.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// URLReport adalah hasil triage sebuah URL atau domain.
type URLReport struct {
	Input       string      `json:"input"`
	Normalized  string      `json:"normalized_url"`
	Host        string      `json:"host"`
	IsIPLiteral bool        `json:"is_ip_literal"`
	GeneratedAt time.Time   `json:"generated_at"`
	DNS         DNSRecords  `json:"dns"`
	Redirects   []HopResult `json:"redirect_chain"`
	FinalURL    string      `json:"final_url,omitempty"`
	TLS         *CertInfo   `json:"tls,omitempty"`
	Geo         []GeoInfo   `json:"geolocation,omitempty"`
	Errors      []string    `json:"errors,omitempty"`
}

// DNSRecords menampung hasil query DNS per tipe record.
type DNSRecords struct {
	A      []string          `json:"A"`
	AAAA   []string          `json:"AAAA"`
	CNAME  string            `json:"CNAME,omitempty"`
	NS     []string          `json:"NS"`
	MX     []string          `json:"MX"`
	TXT    []string          `json:"TXT"`
	Errors map[string]string `json:"errors,omitempty"`
}

// HopResult mencatat satu langkah dalam rantai HTTP redirect.
type HopResult struct {
	Step       int    `json:"step"`
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Status     string `json:"status"`
	Location   string `json:"location,omitempty"`
	Server     string `json:"server,omitempty"`
	XPoweredBy string `json:"x_powered_by,omitempty"`
}

// CertInfo berisi metadata sertifikat TLS beserta hasil verifikasi rantai.
type CertInfo struct {
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	SerialNumber  string    `json:"serial_number"`
	DNSNames      []string  `json:"dns_names,omitempty"`
	ValidFrom     time.Time `json:"valid_from"`
	ValidTo       time.Time `json:"valid_to"`
	DaysRemaining int       `json:"days_remaining"`
	Trusted       bool      `json:"trusted"`
	VerifyError   string    `json:"verify_error,omitempty"`
	SHA256        string    `json:"sha256_fingerprint"`
}

// GeoInfo berisi hasil geolokasi dan ASN untuk satu alamat IP.
type GeoInfo struct {
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	City    string `json:"city,omitempty"`
	ISP     string `json:"isp,omitempty"`
	Org     string `json:"org,omitempty"`
	ASN     string `json:"asn,omitempty"`
	Error   string `json:"error,omitempty"`
}

// APKReport adalah hasil analisis statis sebuah file APK.
type APKReport struct {
	File            string    `json:"file"`
	Size            int64     `json:"size_bytes"`
	MD5             string    `json:"md5"`
	SHA256          string    `json:"sha256"`
	GeneratedAt     time.Time `json:"generated_at"`
	EntriesScanned  int       `json:"entries_scanned"`
	BytesScanned    int64     `json:"bytes_scanned"`
	Findings        []Finding `json:"findings"`
	Container       string    `json:"container,omitempty"`
	ContainerSize   int64     `json:"container_size_bytes,omitempty"`
	ContainerMD5    string    `json:"container_md5,omitempty"`
	ContainerSHA256 string    `json:"container_sha256,omitempty"`
	EntryName       string    `json:"entry_name,omitempty"`
	EntryCipher     string    `json:"entry_cipher,omitempty"`
	Errors          []string  `json:"errors,omitempty"`
}

// Finding adalah satu indikator yang ditemukan di dalam APK.
// Location berisi contoh pertama, Locations berisi daftar lokasi (dibatasi),
// dan Count berisi jumlah total entri yang memuat indikator tersebut.
type Finding struct {
	Category  string   `json:"category"`
	Severity  Severity `json:"severity"`
	Value     string   `json:"value"`
	Location  string   `json:"location"`
	Locations []string `json:"locations,omitempty"`
	Count     int      `json:"entry_count"`
}
