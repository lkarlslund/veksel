package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/store"
)

// Bounds for reading report mail.
const (
	maxReportXMLBytes   = 32 << 20
	maxReportsPerMail   = 10
	maxReportMIMEParts  = 64
	maxReportMIMEDepth  = 5
	maxReportZipEntries = 16
	receivedReportKey   = "report/"
)

// ErrNoReport is returned when a message carries no aggregate report.
var ErrNoReport = errors.New("message carries no DMARC aggregate report")

// ExtractReports returns the aggregate report XML documents in a message:
// plain, gzip or zip compressed, as the body or as attachments.
func ExtractReports(message []byte) ([][]byte, error) {
	parsed, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		return nil, fmt.Errorf("read report message: %w", err)
	}
	walker := reportWalker{}
	if err := walker.walk(textproto.MIMEHeader(parsed.Header), parsed.Body, 0); err != nil {
		return nil, err
	}
	if len(walker.reports) == 0 {
		return nil, ErrNoReport
	}
	return walker.reports, nil
}

type reportWalker struct {
	reports [][]byte
	parts   int
}

func (w *reportWalker) walk(header textproto.MIMEHeader, body io.Reader, depth int) error {
	w.parts++
	if w.parts > maxReportMIMEParts || depth > maxReportMIMEDepth || len(w.reports) >= maxReportsPerMail {
		return nil
	}
	mediaType, params, _ := mime.ParseMediaType(header.Get("Content-Type"))
	if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" {
		reader := multipart.NewReader(body, params["boundary"])
		for {
			part, err := reader.NextRawPart()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("read report message part: %w", err)
			}
			if err := w.walk(part.Header, part, depth+1); err != nil {
				return err
			}
		}
	}
	var decoded io.Reader = body
	switch strings.ToLower(strings.TrimSpace(header.Get("Content-Transfer-Encoding"))) {
	case "base64":
		decoded = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		decoded = quotedprintable.NewReader(body)
	}
	data, err := io.ReadAll(io.LimitReader(decoded, maxReportXMLBytes+1))
	if err != nil || len(data) > maxReportXMLBytes {
		return nil
	}
	documents, err := reportDocuments(data)
	if err != nil {
		return nil
	}
	for _, document := range documents {
		if len(w.reports) < maxReportsPerMail {
			w.reports = append(w.reports, document)
		}
	}
	return nil
}

// reportDocuments recognizes report XML, gzip and zip content by its
// leading bytes, so a mislabelled attachment is still read.
func reportDocuments(data []byte) ([][]byte, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		defer func() { _ = reader.Close() }()
		document, err := readBounded(reader)
		if err != nil {
			return nil, err
		}
		return reportDocuments(document)
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		var documents [][]byte
		for index, file := range archive.File {
			if index == maxReportZipEntries || file.FileInfo().IsDir() || file.UncompressedSize64 > maxReportXMLBytes {
				continue
			}
			reader, err := file.Open()
			if err != nil {
				continue
			}
			document, err := readBounded(reader)
			_ = reader.Close()
			if err == nil && looksLikeReport(document) {
				documents = append(documents, document)
			}
		}
		return documents, nil
	case looksLikeReport(data):
		return [][]byte{data}, nil
	}
	return nil, nil
}

func readBounded(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxReportXMLBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReportXMLBytes {
		return nil, errors.New("DMARC report is too large")
	}
	return data, nil
}

// looksLikeReport reports whether data is XML with a feedback element near
// its start.
func looksLikeReport(data []byte) bool {
	head := data[:min(len(data), 4096)]
	head = bytes.TrimPrefix(bytes.TrimLeft(head, " \t\r\n"), []byte("\xef\xbb\xbf"))
	return bytes.HasPrefix(head, []byte("<")) && bytes.Contains(head, []byte("feedback"))
}

// StoredReport is a received aggregate report as retained.
type StoredReport struct {
	ID         string    `json:"id"`
	ReceivedAt time.Time `json:"received_at"`
	// Recipient is the report address the mail arrived at.
	Recipient string `json:"recipient,omitempty"`
	ParsedReport
}

// ReceivedReports retains the aggregate reports other receivers send about
// the hosted domains.
type ReceivedReports struct {
	store store.Store
	now   func() time.Time
}

// NewReceivedReports opens the received report store.
func NewReceivedReports(ctx context.Context, backend store.Store) (*ReceivedReports, error) {
	if backend == nil {
		return nil, errors.New("DMARC report store is required")
	}
	exists, err := backend.NamespaceExists(ctx, model.NSDMARCReports)
	if err != nil {
		return nil, err
	}
	if !exists {
		if err := backend.CreateNamespace(ctx, model.NSDMARCReports); err != nil && !errors.Is(err, store.ErrExists) {
			return nil, err
		}
	}
	return &ReceivedReports{store: backend, now: time.Now}, nil
}

// ReceivedReportID identifies a report by its reporter, report ID and
// domain, so a report sent twice is kept once.
func ReceivedReportID(report *ParsedReport) string {
	sum := sha256.Sum256([]byte(strings.ToLower(report.OrgName) + "\x00" + report.ReportID + "\x00" + report.Policy.Domain))
	return hex.EncodeToString(sum[:16])
}

// Add stores a validated report. added is false when the same report was
// stored before.
func (r *ReceivedReports) Add(ctx context.Context, report *ParsedReport, recipient string) (stored StoredReport, added bool, err error) {
	if err := report.Validate(); err != nil {
		return StoredReport{}, false, err
	}
	stored = StoredReport{ID: ReceivedReportID(report), ReceivedAt: r.now().UTC(), Recipient: strings.ToLower(recipient), ParsedReport: *report}
	value, err := json.Marshal(stored)
	if err != nil {
		return StoredReport{}, false, err
	}
	if err := r.store.Put(ctx, model.NSDMARCReports, receivedKey(stored), value); err != nil {
		if errors.Is(err, store.ErrExists) {
			return stored, false, nil
		}
		return StoredReport{}, false, fmt.Errorf("store DMARC report: %w", err)
	}
	return stored, true, nil
}

func receivedKey(report StoredReport) string {
	return receivedReportKey + report.End.Format(time.DateOnly) + "/" + report.ID
}

// Since returns the reports whose period ended on or after since, newest
// first.
func (r *ReceivedReports) Since(ctx context.Context, since time.Time) ([]StoredReport, error) {
	sinceDay := since.UTC().Format(time.DateOnly)
	var reports []StoredReport
	err := r.store.Iterate(ctx, model.NSDMARCReports, receivedReportKey, func(key string, value []byte) (bool, error) {
		day, _, _ := strings.Cut(strings.TrimPrefix(key, receivedReportKey), "/")
		if day < sinceDay {
			return true, nil
		}
		var report StoredReport
		if err := json.Unmarshal(value, &report); err != nil {
			return true, nil
		}
		reports = append(reports, report)
		return true, nil
	})
	sort.SliceStable(reports, func(i, j int) bool {
		if !reports[i].End.Equal(reports[j].End) {
			return reports[i].End.After(reports[j].End)
		}
		return reports[i].ReceivedAt.After(reports[j].ReceivedAt)
	})
	return reports, err
}

// Get returns one stored report.
func (r *ReceivedReports) Get(ctx context.Context, id string) (StoredReport, error) {
	var found []byte
	err := r.store.Iterate(ctx, model.NSDMARCReports, receivedReportKey, func(key string, value []byte) (bool, error) {
		if strings.HasSuffix(key, "/"+id) {
			found = slices.Clone(value)
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return StoredReport{}, err
	}
	if found == nil {
		return StoredReport{}, store.ErrNotFound
	}
	var report StoredReport
	return report, json.Unmarshal(found, &report)
}

// CleanupBefore removes reports whose period ended before cutoff.
func (r *ReceivedReports) CleanupBefore(ctx context.Context, cutoff time.Time) (int, error) {
	cutoffDay := cutoff.UTC().Format(time.DateOnly)
	keys, err := r.store.Scan(ctx, model.NSDMARCReports, receivedReportKey)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, key := range keys {
		day, _, _ := strings.Cut(strings.TrimPrefix(key, receivedReportKey), "/")
		if day >= cutoffDay {
			continue
		}
		if err := r.store.Delete(ctx, model.NSDMARCReports, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// DomainSummary totals the received reports for one domain.
type DomainSummary struct {
	Domain    string    `json:"domain"`
	Policy    string    `json:"policy,omitempty"`
	Reports   int       `json:"reports"`
	Reporters []string  `json:"reporters"`
	Messages  int64     `json:"messages"`
	Failed    int64     `json:"failed"`
	LastEnd   time.Time `json:"last_end"`
}

// SourceSummary totals what the reporters saw from one sending address for
// one domain.
type SourceSummary struct {
	Domain       string           `json:"domain"`
	SourceIP     string           `json:"source_ip"`
	Messages     int64            `json:"messages"`
	Failed       int64            `json:"failed"`
	DKIMPass     int64            `json:"dkim_pass"`
	SPFPass      int64            `json:"spf_pass"`
	Dispositions map[string]int64 `json:"dispositions"`
	Reporters    []string         `json:"reporters"`
	HeaderFrom   []string         `json:"header_from"`
	DKIMDomains  []string         `json:"dkim_domains,omitempty"`
	SPFDomains   []string         `json:"spf_domains,omitempty"`
	LastEnd      time.Time        `json:"last_end"`
}

// ReceivedSummary groups reports by domain and by sending source.
type ReceivedSummary struct {
	Domains []DomainSummary `json:"domains"`
	Sources []SourceSummary `json:"sources"`
}

// Summarize totals reports per domain and per sending source. Sources that
// failed DMARC come first.
func Summarize(reports []StoredReport) ReceivedSummary {
	domains := map[string]*DomainSummary{}
	sources := map[string]*SourceSummary{}
	for _, report := range reports {
		domain := domains[report.Policy.Domain]
		if domain == nil {
			domain = &DomainSummary{Domain: report.Policy.Domain}
			domains[report.Policy.Domain] = domain
		}
		domain.Reports++
		domain.Reporters = addUnique(domain.Reporters, report.OrgName)
		if report.End.After(domain.LastEnd) || domain.Policy == "" {
			domain.LastEnd, domain.Policy = report.End, report.Policy.P
		}
		for _, record := range report.Records {
			key := report.Policy.Domain + "\x00" + record.SourceIP
			source := sources[key]
			if source == nil {
				source = &SourceSummary{Domain: report.Policy.Domain, SourceIP: record.SourceIP, Dispositions: map[string]int64{}}
				sources[key] = source
			}
			domain.Messages += record.Count
			source.Messages += record.Count
			if !record.Pass() {
				domain.Failed += record.Count
				source.Failed += record.Count
			}
			if record.DKIM == "pass" {
				source.DKIMPass += record.Count
			}
			if record.SPF == "pass" {
				source.SPFPass += record.Count
			}
			disposition := record.Disposition
			if disposition == "" {
				disposition = "none"
			}
			source.Dispositions[disposition] += record.Count
			source.Reporters = addUnique(source.Reporters, report.OrgName)
			source.HeaderFrom = addUnique(source.HeaderFrom, record.HeaderFrom)
			for _, result := range record.DKIMResults {
				source.DKIMDomains = addUnique(source.DKIMDomains, result.Domain+"="+result.Result)
			}
			for _, result := range record.SPFResults {
				source.SPFDomains = addUnique(source.SPFDomains, result.Domain+"="+result.Result)
			}
			if report.End.After(source.LastEnd) {
				source.LastEnd = report.End
			}
		}
	}
	summary := ReceivedSummary{Domains: make([]DomainSummary, 0, len(domains)), Sources: make([]SourceSummary, 0, len(sources))}
	for _, domain := range domains {
		summary.Domains = append(summary.Domains, *domain)
	}
	for _, source := range sources {
		summary.Sources = append(summary.Sources, *source)
	}
	sort.Slice(summary.Domains, func(i, j int) bool { return summary.Domains[i].Domain < summary.Domains[j].Domain })
	sort.Slice(summary.Sources, func(i, j int) bool {
		a, b := summary.Sources[i], summary.Sources[j]
		if a.Failed != b.Failed {
			return a.Failed > b.Failed
		}
		if a.Messages != b.Messages {
			return a.Messages > b.Messages
		}
		return a.Domain+a.SourceIP < b.Domain+b.SourceIP
	})
	return summary
}

func addUnique(values []string, value string) []string {
	if value == "" || slices.Contains(values, value) || len(values) >= 20 {
		return values
	}
	return append(values, value)
}
