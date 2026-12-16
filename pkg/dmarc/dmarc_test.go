package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lkarlslund/veksel/pkg/store/jsonstore"
)

// sampleReport has the shape receivers send (RFC 7489 Appendix C): one
// passing source and one source that fails both DKIM and SPF alignment.
const sampleReport = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>receiver.example</org_name>
    <email>noreply-dmarc@receiver.example</email>
    <extra_contact_info>https://receiver.example/dmarc</extra_contact_info>
    <report_id>12345678901234567890</report_id>
    <date_range><begin>1765756800</begin><end>1765843199</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>Example.COM</domain><adkim>r</adkim><aspf>r</aspf><p>none</p><sp>none</sp><pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip><count>12</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><selector>veksel</selector><result>pass</result></dkim>
      <spf><domain>example.com</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>2001:db8::25</source_ip><count>3</count>
      <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf>
        <reason><type>forwarded</type><comment>list</comment></reason></policy_evaluated>
    </row>
    <identifiers><envelope_from>lists.example.net</envelope_from><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>lists.example.net</domain><result>pass</result></dkim>
      <spf><domain>lists.example.net</domain><scope>mfrom</scope><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row><source_ip>not-an-ip</source_ip><count>1</count></row>
  </record>
</feedback>`

func TestParseReadsReceiverReports(t *testing.T) {
	report, err := Parse([]byte(sampleReport))
	if err != nil {
		t.Fatal(err)
	}
	if err := report.Validate(); err != nil {
		t.Fatal(err)
	}
	if report.OrgName != "receiver.example" || report.ReportID != "12345678901234567890" || report.Email != "noreply-dmarc@receiver.example" {
		t.Fatalf("metadata = %+v", report)
	}
	if report.Policy != (PublishedPolicy{Domain: "example.com", ADKIM: "r", ASPF: "r", P: "none", SP: "none", Pct: 100}) {
		t.Fatalf("policy = %+v", report.Policy)
	}
	if !report.Begin.Equal(time.Unix(1765756800, 0)) || !report.End.Equal(time.Unix(1765843199, 0)) {
		t.Fatalf("period = %s .. %s", report.Begin, report.End)
	}
	if len(report.Records) != 2 || report.SkippedRecords != 1 {
		t.Fatalf("records = %d, skipped = %d", len(report.Records), report.SkippedRecords)
	}
	passing, failing := report.Records[0], report.Records[1]
	if !passing.Pass() || passing.Count != 12 || passing.DKIMResults[0] != (AggregateAuthResult{Domain: "example.com", Selector: "veksel", Result: "pass"}) {
		t.Fatalf("passing record = %+v", passing)
	}
	if failing.Pass() || failing.SourceIP != "2001:db8::25" || failing.EnvelopeFrom != "lists.example.net" || len(failing.Reasons) != 1 || failing.Reasons[0] != "forwarded list" {
		t.Fatalf("failing record = %+v", failing)
	}
	if failing.SPFResults[0] != (AggregateAuthResult{Domain: "lists.example.net", Selector: "mfrom", Result: "pass"}) {
		t.Fatalf("SPF results = %+v", failing.SPFResults)
	}
	if total, failed := report.Messages(); total != 15 || failed != 3 {
		t.Fatalf("messages = %d, failed = %d", total, failed)
	}
}

func TestParseAcceptsReportNamespaces(t *testing.T) {
	for _, namespace := range []string{"http://dmarc.org/dmarc-xml/0.1", "urn:ietf:params:xml:ns:dmarc-2.0"} {
		document := strings.Replace(sampleReport, "<feedback>", `<feedback xmlns="`+namespace+`">`, 1)
		report, err := Parse([]byte(document))
		if err != nil || report.Policy.Domain != "example.com" || len(report.Records) != 2 {
			t.Fatalf("%s: report = %+v, err = %v", namespace, report, err)
		}
	}
}

func TestParseRefusesDocumentsThatAreNotReports(t *testing.T) {
	for name, document := range map[string]string{
		"not XML":          "<feedback",
		"other root":       `<report><report_metadata><date_range><begin>1</begin><end>2</end></date_range></report_metadata></report>`,
		"no period":        `<feedback><report_metadata><org_name>x</org_name></report_metadata></feedback>`,
		"negative period":  `<feedback><report_metadata><date_range><begin>-1</begin><end>2</end></date_range></report_metadata></feedback>`,
		"oversized period": `<feedback><report_metadata><date_range><begin>1</begin><end>99999999999999999999</end></date_range></report_metadata></feedback>`,
	} {
		if _, err := Parse([]byte(document)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestValidateRequiresReporterReportAndDomain(t *testing.T) {
	valid := func() *ParsedReport {
		report, err := Parse([]byte(sampleReport))
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	for name, change := range map[string]func(*ParsedReport){
		"org name":  func(r *ParsedReport) { r.OrgName = "" },
		"report ID": func(r *ParsedReport) { r.ReportID = "" },
		"domain":    func(r *ParsedReport) { r.Policy.Domain = "" },
		"period":    func(r *ParsedReport) { r.End = r.Begin.Add(-time.Second) },
	} {
		report := valid()
		change(report)
		if report.Validate() == nil {
			t.Errorf("missing %s validated", name)
		}
	}
}

func reportMail(t *testing.T, contentType string, payload []byte) []byte {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString(payload)
	var lines []string
	for len(encoded) > 76 {
		lines, encoded = append(lines, encoded[:76]), encoded[76:]
	}
	lines = append(lines, encoded)
	return []byte("From: noreply-dmarc@receiver.example\r\nTo: dmarc@example.com\r\nSubject: Report domain: example.com\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nThis is an aggregate report.\r\n--b1\r\n" +
		"Content-Type: " + contentType + "\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment\r\n\r\n" +
		strings.Join(lines, "\r\n") + "\r\n--b1--\r\n")
}

func TestExtractReportsReadsPlainGzipAndZipAttachments(t *testing.T) {
	var gzipped bytes.Buffer
	writer := gzip.NewWriter(&gzipped)
	_, _ = writer.Write([]byte(sampleReport))
	_ = writer.Close()
	var zipped bytes.Buffer
	archive := zip.NewWriter(&zipped)
	file, _ := archive.Create("receiver.example!example.com!1765756800!1765843199.xml")
	_, _ = file.Write([]byte(sampleReport))
	_ = archive.Close()
	for name, message := range map[string][]byte{
		"xml":  reportMail(t, "text/xml", []byte(sampleReport)),
		"gzip": reportMail(t, "application/gzip", gzipped.Bytes()),
		"zip":  reportMail(t, "application/zip", zipped.Bytes()),
		// Mislabelled content is recognized by its leading bytes.
		"mislabelled": reportMail(t, "application/octet-stream", gzipped.Bytes()),
		"body":        []byte("From: a@receiver.example\r\nContent-Type: text/xml\r\n\r\n" + sampleReport),
	} {
		documents, err := ExtractReports(message)
		if err != nil || len(documents) != 1 {
			t.Fatalf("%s: documents = %d, err = %v", name, len(documents), err)
		}
		if report, err := Parse(documents[0]); err != nil || report.ReportID != "12345678901234567890" {
			t.Fatalf("%s: report = %+v, err = %v", name, report, err)
		}
	}
	if _, err := ExtractReports([]byte("From: a@example.net\r\nSubject: hello\r\n\r\nJust a note.\r\n")); !errors.Is(err, ErrNoReport) {
		t.Fatalf("plain mail: err = %v", err)
	}
}

func TestReceivedReportsKeepEachReportOnceAndExpire(t *testing.T) {
	backend, err := jsonstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	reports, err := NewReceivedReports(t.Context(), backend)
	if err != nil {
		t.Fatal(err)
	}
	report, _ := Parse([]byte(sampleReport))
	stored, added, err := reports.Add(t.Context(), report, "DMARC@example.com")
	if err != nil || !added || stored.Recipient != "dmarc@example.com" {
		t.Fatalf("first add: %+v, added = %v, err = %v", stored, added, err)
	}
	if _, added, err := reports.Add(t.Context(), report, "dmarc@example.com"); err != nil || added {
		t.Fatalf("duplicate add: added = %v, err = %v", added, err)
	}
	later := *report
	later.ReportID, later.Begin, later.End = "later", report.Begin.AddDate(0, 0, 1), report.End.AddDate(0, 0, 1)
	if _, _, err := reports.Add(t.Context(), &later, "dmarc@example.com"); err != nil {
		t.Fatal(err)
	}
	all, err := reports.Since(t.Context(), report.Begin.AddDate(0, 0, -1))
	if err != nil || len(all) != 2 || all[0].ReportID != "later" {
		t.Fatalf("since = %+v, err = %v", all, err)
	}
	if got, err := reports.Get(t.Context(), stored.ID); err != nil || got.ReportID != report.ReportID || len(got.Records) != 2 {
		t.Fatalf("get = %+v, err = %v", got, err)
	}
	removed, err := reports.CleanupBefore(t.Context(), later.End.Truncate(24*time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("cleanup removed %d, err = %v", removed, err)
	}
	if left, _ := reports.Since(t.Context(), time.Time{}); len(left) != 1 || left[0].ReportID != "later" {
		t.Fatalf("left = %+v", left)
	}
}

func TestSummarizePutsFailingSourcesFirst(t *testing.T) {
	report, _ := Parse([]byte(sampleReport))
	other := *report
	other.OrgName, other.ReportID = "other.example", "2"
	summary := Summarize([]StoredReport{{ID: "a", ParsedReport: *report}, {ID: "b", ParsedReport: other}})
	if len(summary.Domains) != 1 {
		t.Fatalf("domains = %+v", summary.Domains)
	}
	domain := summary.Domains[0]
	if domain.Domain != "example.com" || domain.Reports != 2 || domain.Messages != 30 || domain.Failed != 6 || len(domain.Reporters) != 2 || domain.Policy != "none" {
		t.Fatalf("domain = %+v", domain)
	}
	if len(summary.Sources) != 2 || summary.Sources[0].SourceIP != "2001:db8::25" || summary.Sources[0].Failed != 6 {
		t.Fatalf("sources = %+v", summary.Sources)
	}
	passing := summary.Sources[1]
	if passing.Messages != 24 || passing.DKIMPass != 24 || passing.SPFPass != 24 || passing.Dispositions["none"] != 24 || passing.DKIMDomains[0] != "example.com=pass" {
		t.Fatalf("passing source = %+v", passing)
	}
}
