package app

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/dmarc"
)

type adminDMARCReportJob struct {
	ID            string    `json:"id"`
	Day           string    `json:"day"`
	PolicyDomain  string    `json:"policy_domain"`
	Destination   string    `json:"destination"`
	Recipient     string    `json:"recipient,omitempty"`
	Status        string    `json:"status"`
	ReportID      string    `json:"report_id"`
	Filename      string    `json:"filename"`
	Attempts      int       `json:"attempts"`
	LastError     string    `json:"last_error,omitempty"`
	LastAttemptAt time.Time `json:"last_attempt_at,omitzero"`
	NextAttemptAt time.Time `json:"next_attempt_at,omitzero"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}
type adminDMARCReportPage struct {
	Items      []adminDMARCReportJob `json:"items"`
	Days       []string              `json:"retained_days"`
	Running    bool                  `json:"scheduler_running"`
	Page       int                   `json:"page"`
	PageSize   int                   `json:"page_size"`
	Total      int                   `json:"total"`
	TotalPages int                   `json:"total_pages"`
}

func (h *Handler) requireDMARCAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !h.isAdmin(r.Context(), currentActor(r).ID) {
		jsonError(w, http.StatusForbidden, "forbidden")
		return false
	}
	if h.dmarcAggregateAdmin == nil {
		jsonError(w, http.StatusServiceUnavailable, "DMARC aggregate administration is unavailable")
		return false
	}
	return true
}
func (h *Handler) apiAdminDMARCReports(w http.ResponseWriter, r *http.Request) {
	if !h.requireDMARCAdmin(w, r) {
		return
	}
	page, pageSize, err := quotaPageParameters(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	status := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	if status != "" && !oneOf(status, dmarc.AggregateReportPending, dmarc.AggregateReportRetrying, dmarc.AggregateReportDelivered, dmarc.AggregateReportIgnored, dmarc.AggregateReportExpired) {
		jsonError(w, http.StatusBadRequest, "invalid DMARC report status")
		return
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	jobs, err := h.dmarcAggregateAdmin.Jobs(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	days, err := h.dmarcAggregateAdmin.Days(r.Context())
	if err != nil {
		apiError(w, err)
		return
	}
	filtered := jobs[:0]
	for _, job := range jobs {
		if status != "" && job.Status != status {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(strings.Join([]string{job.Day, job.PolicyDomain, job.Destination, job.Recipient, job.Status, job.LastError}, " ")), query) {
			continue
		}
		filtered = append(filtered, job)
	}
	sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].UpdatedAt.After(filtered[j].UpdatedAt) })
	start, end, pages := pageBounds(len(filtered), page, pageSize)
	if page > pages {
		page = pages
		start, end, _ = pageBounds(len(filtered), page, pageSize)
	}
	views := make([]adminDMARCReportJob, 0, end-start)
	for _, job := range filtered[start:end] {
		views = append(views, projectDMARCReportJob(job))
	}
	jsonResponse(w, http.StatusOK, adminDMARCReportPage{Items: views, Days: days, Running: h.dmarcReportingRunning(), Page: page, PageSize: pageSize, Total: len(filtered), TotalPages: pages})
}
func projectDMARCReportJob(job dmarc.AggregateReportJob) adminDMARCReportJob {
	return adminDMARCReportJob{ID: job.ID, Day: job.Day, PolicyDomain: job.PolicyDomain, Destination: job.Destination, Recipient: job.Recipient, Status: job.Status, ReportID: job.ReportID, Filename: job.Filename, Attempts: job.Attempts, LastError: job.LastError, LastAttemptAt: job.LastAttemptAt, NextAttemptAt: job.NextAttemptAt, CreatedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt}
}
func (h *Handler) apiAdminRetryDMARCReports(w http.ResponseWriter, r *http.Request) {
	if !h.requireDMARCAdmin(w, r) {
		return
	}
	if h.dmarcAggregateRunner == nil || !h.dmarcReportingRunning() {
		jsonError(w, http.StatusServiceUnavailable, "DMARC report scheduler is not configured")
		return
	}
	day := r.PathValue("day")
	start, err := time.Parse(time.DateOnly, day)
	if err != nil || !start.Add(24*time.Hour).Before(time.Now().UTC().Add(time.Second)) {
		jsonError(w, http.StatusBadRequest, "a completed UTC report day is required")
		return
	}
	jobs, err := h.dmarcAggregateRunner.ProcessDay(r.Context(), day)
	if err != nil {
		apiError(w, err)
		return
	}
	h.audit.Log(currentActor(r).ID, "dmarc.aggregate.retry", day, map[string]string{"jobs": strconv.Itoa(len(jobs))})
	states := make(map[string]int)
	for _, job := range jobs {
		states[job.Status]++
	}
	jsonResponse(w, http.StatusOK, map[string]any{"jobs": len(jobs), "states": states})
}

// DMARCReportStore is the received aggregate report store administrators read.
type DMARCReportStore interface {
	Since(context.Context, time.Time) ([]dmarc.StoredReport, error)
	Get(context.Context, string) (dmarc.StoredReport, error)
}

// ConfigureDMARCReports installs the received report store.
func (h *Handler) ConfigureDMARCReports(reports DMARCReportStore) { h.dmarcReports = reports }

// adminReceivedDMARCReport lists one received report without its records.
type adminReceivedDMARCReport struct {
	ID         string    `json:"id"`
	OrgName    string    `json:"org_name"`
	Email      string    `json:"email,omitempty"`
	ReportID   string    `json:"report_id"`
	Domain     string    `json:"domain"`
	Policy     string    `json:"policy,omitempty"`
	Begin      time.Time `json:"begin"`
	End        time.Time `json:"end"`
	ReceivedAt time.Time `json:"received_at"`
	Recipient  string    `json:"recipient,omitempty"`
	Messages   int64     `json:"messages"`
	Failed     int64     `json:"failed"`
	Sources    int       `json:"sources"`
}

const maxListedReceivedReports = 500

// apiAdminReceivedDMARCReports summarizes the aggregate reports received
// about the hosted domains over the last days (default 30), optionally for
// one domain.
func (h *Handler) apiAdminReceivedDMARCReports(w http.ResponseWriter, r *http.Request) {
	if !h.requireReceivedDMARCAdmin(w, r) {
		return
	}
	days := 30
	if value := r.URL.Query().Get("days"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 3650 {
			jsonError(w, http.StatusBadRequest, "days must be between 1 and 3650")
			return
		}
		days = parsed
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	stored, err := h.dmarcReports.Since(r.Context(), time.Now().UTC().AddDate(0, 0, -days))
	if err != nil {
		apiError(w, err)
		return
	}
	domains := []string{}
	selected := stored[:0]
	for _, report := range stored {
		if !slices.Contains(domains, report.Policy.Domain) {
			domains = append(domains, report.Policy.Domain)
		}
		if domain == "" || report.Policy.Domain == domain {
			selected = append(selected, report)
		}
	}
	sort.Strings(domains)
	listed := make([]adminReceivedDMARCReport, 0, min(len(selected), maxListedReceivedReports))
	for _, report := range selected[:min(len(selected), maxListedReceivedReports)] {
		messages, failed := report.Messages()
		listed = append(listed, adminReceivedDMARCReport{ID: report.ID, OrgName: report.OrgName, Email: report.Email, ReportID: report.ReportID,
			Domain: report.Policy.Domain, Policy: report.Policy.P, Begin: report.Begin, End: report.End, ReceivedAt: report.ReceivedAt,
			Recipient: report.Recipient, Messages: messages, Failed: failed, Sources: len(report.Records)})
	}
	addresses := []string{}
	if cfg := h.effectiveConfig(); cfg != nil {
		addresses = append(addresses, cfg.DmarcReportAddresses...)
	}
	jsonResponse(w, http.StatusOK, map[string]any{"days": days, "domain": domain, "domains": domains, "summary": dmarc.Summarize(selected),
		"reports": listed, "total_reports": len(selected), "addresses": addresses})
}

// apiAdminReceivedDMARCReport returns one received report with its records.
func (h *Handler) apiAdminReceivedDMARCReport(w http.ResponseWriter, r *http.Request) {
	if !h.requireReceivedDMARCAdmin(w, r) {
		return
	}
	report, err := h.dmarcReports.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		apiError(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, report)
}

func (h *Handler) requireReceivedDMARCAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !h.isAdmin(r.Context(), currentActor(r).ID) {
		jsonError(w, http.StatusForbidden, "forbidden")
		return false
	}
	if h.dmarcReports == nil {
		jsonError(w, http.StatusServiceUnavailable, "received DMARC reports are unavailable")
		return false
	}
	return true
}
