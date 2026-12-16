package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lkarlslund/veksel/pkg/dmarc"
	"github.com/lkarlslund/veksel/pkg/store"
)

type testDMARCAdmin struct {
	days      []string
	jobs      []dmarc.AggregateReportJob
	processed string
}

func (a *testDMARCAdmin) Days(context.Context) ([]string, error) {
	return append([]string(nil), a.days...), nil
}
func (a *testDMARCAdmin) Jobs(context.Context) ([]dmarc.AggregateReportJob, error) {
	return append([]dmarc.AggregateReportJob(nil), a.jobs...), nil
}
func (a *testDMARCAdmin) ProcessDay(_ context.Context, day string) ([]dmarc.AggregateReportJob, error) {
	a.processed = day
	return append([]dmarc.AggregateReportJob(nil), a.jobs...), nil
}

func TestDMARCAggregateAdministrationIsAdminOnlyAndPayloadFree(t *testing.T) {
	server, ts, _, _, handler := managedTestApp(t)
	admin := testClient(t)
	csrf := setupAndLogin(t, server, admin, "owner")
	now := time.Now().UTC()
	service := &testDMARCAdmin{days: []string{"2026-08-26"}, jobs: []dmarc.AggregateReportJob{{ID: "job", Day: "2026-08-26", PolicyDomain: "sender.test", Destination: "mailto:reports@external.test", Recipient: "reports@external.test", Status: dmarc.AggregateReportRetrying, ReportID: "report", Filename: "report.xml.gz", GZIP: []byte("secret-payload"), Attempts: 2, LastError: "temporary", UpdatedAt: now}}}
	handler.ConfigureDMARCAggregates(service, service, true)
	response := authenticatedJSON(t, admin, http.MethodGet, server.URL+"/api/v1/admin/security/dmarc-reports?status=retrying&q=sender&page=1&page_size=25", "", "")
	var page adminDMARCReportPage
	if err := json.NewDecoder(response.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	encoded, _ := json.Marshal(page)
	if response.StatusCode != http.StatusOK || page.Total != 1 || !page.Running || strings.Contains(string(encoded), "secret-payload") || strings.Contains(string(encoded), `"gzip"`) {
		t.Fatalf("status=%d page=%+v JSON=%s", response.StatusCode, page, encoded)
	}
	response = authenticatedJSON(t, admin, http.MethodPost, server.URL+"/api/v1/admin/security/dmarc-reports/2026-08-26/retry", csrf, `{}`)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || service.processed != "2026-08-26" {
		t.Fatalf("retry status=%d day=%q", response.StatusCode, service.processed)
	}
	if err := ts.UserStore().Create(t.Context(), "viewer", "Viewer", "password123"); err != nil {
		t.Fatal(err)
	}
	viewer := testClient(t)
	loginExistingUser(t, viewer, server.URL, "viewer")
	response = authenticatedJSON(t, viewer, http.MethodGet, server.URL+"/api/v1/admin/security/dmarc-reports", "", "")
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer status=%d", response.StatusCode)
	}
}

func TestDMARCAggregateAdministrationValidatesInput(t *testing.T) {
	server, _, _, _, handler := managedTestApp(t)
	admin := testClient(t)
	csrf := setupAndLogin(t, server, admin, "owner")
	service := &testDMARCAdmin{}
	handler.ConfigureDMARCAggregates(service, service, true)
	for _, endpoint := range []string{"/api/v1/admin/security/dmarc-reports?status=unknown", "/api/v1/admin/security/dmarc-reports?page_size=101"} {
		response := authenticatedJSON(t, admin, http.MethodGet, server.URL+endpoint, "", "")
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Errorf("%s status=%d", endpoint, response.StatusCode)
		}
	}
	response := authenticatedJSON(t, admin, http.MethodPost, server.URL+"/api/v1/admin/security/dmarc-reports/not-a-day/retry", csrf, `{}`)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad retry status=%d", response.StatusCode)
	}
}

type testReceivedDMARCReports struct{ reports []dmarc.StoredReport }

func (r testReceivedDMARCReports) Since(_ context.Context, since time.Time) ([]dmarc.StoredReport, error) {
	var found []dmarc.StoredReport
	for _, report := range r.reports {
		if !report.End.Before(since) {
			found = append(found, report)
		}
	}
	return found, nil
}

func (r testReceivedDMARCReports) Get(_ context.Context, id string) (dmarc.StoredReport, error) {
	for _, report := range r.reports {
		if report.ID == id {
			return report, nil
		}
	}
	return dmarc.StoredReport{}, store.ErrNotFound
}

func TestReceivedDMARCReportsSummarizeForAdministratorsOnly(t *testing.T) {
	server, ts, _, _, handler := managedTestApp(t)
	admin := testClient(t)
	setupAndLogin(t, server, admin, "owner")
	now := time.Now().UTC()
	report := func(id, domain string, end time.Time, failed int64) dmarc.StoredReport {
		return dmarc.StoredReport{ID: id, ReceivedAt: end, ParsedReport: dmarc.ParsedReport{OrgName: "receiver.example", ReportID: id, Begin: end.Add(-24 * time.Hour), End: end,
			Policy: dmarc.PublishedPolicy{Domain: domain, P: "none"}, Records: []dmarc.ParsedRecord{
				{SourceIP: "192.0.2.10", Count: 10, DKIM: "pass", SPF: "pass", HeaderFrom: domain},
				{SourceIP: "198.51.100.7", Count: failed, DKIM: "fail", SPF: "fail", HeaderFrom: domain}}}}
	}
	handler.ConfigureDMARCReports(testReceivedDMARCReports{reports: []dmarc.StoredReport{
		report("recent", "example.test", now.Add(-48*time.Hour), 2),
		report("other", "example.org", now.Add(-72*time.Hour), 0),
		report("old", "example.test", now.AddDate(0, 0, -60), 5)}})

	response := authenticatedJSON(t, admin, http.MethodGet, server.URL+"/api/v1/admin/security/dmarc-received?domain=example.test", "", "")
	var page struct {
		Domains []string              `json:"domains"`
		Summary dmarc.ReceivedSummary `json:"summary"`
		Reports []struct {
			ID       string `json:"id"`
			Messages int64  `json:"messages"`
			Failed   int64  `json:"failed"`
		} `json:"reports"`
		Total int `json:"total_reports"`
	}
	if err := json.NewDecoder(response.Body).Decode(&page); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || page.Total != 1 || len(page.Reports) != 1 || page.Reports[0].ID != "recent" || page.Reports[0].Failed != 2 ||
		strings.Join(page.Domains, ",") != "example.org,example.test" || len(page.Summary.Domains) != 1 || page.Summary.Sources[0].SourceIP != "198.51.100.7" {
		t.Fatalf("status = %d, page = %+v", response.StatusCode, page)
	}

	response = authenticatedJSON(t, admin, http.MethodGet, server.URL+"/api/v1/admin/security/dmarc-received/recent", "", "")
	var detail dmarc.StoredReport
	if err := json.NewDecoder(response.Body).Decode(&detail); err != nil || len(detail.Records) != 2 {
		t.Fatalf("detail = %+v, err = %v", detail, err)
	}
	response.Body.Close()
	for _, endpoint := range []string{"/api/v1/admin/security/dmarc-received?days=0", "/api/v1/admin/security/dmarc-received/missing"} {
		response = authenticatedJSON(t, admin, http.MethodGet, server.URL+endpoint, "", "")
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest && response.StatusCode != http.StatusNotFound {
			t.Fatalf("%s status = %d", endpoint, response.StatusCode)
		}
	}

	if err := ts.UserStore().Create(t.Context(), "viewer", "Viewer", "password123"); err != nil {
		t.Fatal(err)
	}
	viewer := testClient(t)
	loginExistingUser(t, viewer, server.URL, "viewer")
	response = authenticatedJSON(t, viewer, http.MethodGet, server.URL+"/api/v1/admin/security/dmarc-received", "", "")
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer status = %d", response.StatusCode)
	}
}
