package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/config"
	"github.com/lkarlslund/veksel/pkg/dmarc"
	"github.com/lkarlslund/veksel/pkg/log"
	"github.com/lkarlslund/veksel/pkg/messagetrace"
	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/smtp"
)

// dmarcReportKeys are the settings for received DMARC aggregate reports.
var dmarcReportKeys = []string{"dmarc_report_addresses", "dmarc_report_retention_days"}

// openDMARCReports opens the received report store and installs the report
// addresses. An exact address off the hosted domains is reported but not
// fatal at startup; it never matches a recipient.
func (s *server) openDMARCReports(ctx context.Context) error {
	reports, err := dmarc.NewReceivedReports(ctx, s.ts.Store())
	if err != nil {
		return startupError("initialize received DMARC reports", err)
	}
	s.dmarcReports = reports
	addresses, err := config.ParseDMARCReportAddresses(s.cfg.DmarcReportAddresses)
	if err == nil {
		err = s.checkDMARCReportAddresses(addresses)
	}
	if err != nil {
		log.Warn("DMARC report addresses need attention", "error", err)
	}
	s.delivery.dmarcReportAddresses.Store(&addresses)
	s.delivery.dmarcReportRetentionDays.Store(int64(s.cfg.DmarcReportRetentionDays))
	s.cleanupDMARCReports()
	s.background.Every(24*time.Hour, false, s.cleanupDMARCReports)
	return nil
}

// applyDMARCReports replaces the live report addresses and retention.
func (s *server) applyDMARCReports(cfg *config.Config) error {
	addresses, err := config.ParseDMARCReportAddresses(cfg.DmarcReportAddresses)
	if err != nil {
		return err
	}
	if err := s.checkDMARCReportAddresses(addresses); err != nil {
		return err
	}
	s.delivery.dmarcReportAddresses.Store(&addresses)
	s.delivery.dmarcReportRetentionDays.Store(int64(cfg.DmarcReportRetentionDays))
	s.spawn(s.cleanupDMARCReports)
	return nil
}

// checkDMARCReportAddresses requires exact report addresses to be on a
// hosted domain.
func (s *server) checkDMARCReportAddresses(addresses config.HostedAddresses) error {
	for _, address := range addresses.Addresses {
		_, domain, _ := strings.Cut(address, "@")
		hosted, err := s.isHostedDomain(s.ctx, domain)
		if err != nil {
			return fmt.Errorf("check DMARC report address domain: %w", err)
		}
		if !hosted {
			return fmt.Errorf("dmarc_report_addresses entry %q is not on a hosted domain", address)
		}
	}
	return nil
}

// isDMARCReportAddress reports whether addr receives DMARC aggregate
// reports: an exact report address, or a report local part on a hosted
// domain. It takes precedence over any alias or mailbox at the address.
func (s *server) isDMARCReportAddress(ctx context.Context, addr string) (bool, error) {
	addresses := s.delivery.dmarcReportAddresses.Load()
	if addresses == nil {
		return false, nil
	}
	addr = strings.ToLower(addr)
	local, domain, ok := strings.Cut(addr, "@")
	if !ok {
		return false, nil
	}
	if slices.Contains(addresses.Addresses, addr) {
		return true, nil
	}
	if !slices.Contains(addresses.LocalParts, local) {
		return false, nil
	}
	return s.isHostedDomain(ctx, domain)
}

// recordDMARCReport reads the aggregate reports in a message sent to report
// addresses and keeps those about a hosted domain or one of its subdomains.
// Each report address gets a message trace record, since report mail never
// enters the queue that traces ordinary deliveries.
func (s *server) recordDMARCReport(ctx context.Context, mail smtp.ReportMail) {
	status, outcome := "discarded", ""
	documents, err := dmarc.ExtractReports(mail.Message)
	if err != nil {
		outcome = err.Error()
	}
	var kept, duplicate, refused []string
	for _, document := range documents {
		report, err := dmarc.Parse(document)
		if err == nil {
			err = report.Validate()
		}
		if err != nil {
			refused = append(refused, err.Error())
			continue
		}
		hosted, err := s.hostedReportDomain(ctx, report.Policy.Domain)
		if err != nil || !hosted {
			refused = append(refused, "report about "+report.Policy.Domain+", which is not hosted here")
			continue
		}
		stored, added, err := s.dmarcReports.Add(ctx, report, mail.Recipients[0])
		switch {
		case err != nil:
			log.Error("store DMARC aggregate report", "reporter", report.OrgName, "domain", report.Policy.Domain, "error", err)
			refused = append(refused, "could not store the report from "+report.OrgName)
		case added:
			kept = append(kept, report.OrgName+" about "+report.Policy.Domain)
			log.Info("DMARC aggregate report received", "reporter", report.OrgName, "domain", report.Policy.Domain, "id", stored.ID, "records", len(report.Records))
		default:
			duplicate = append(duplicate, report.OrgName+" about "+report.Policy.Domain)
		}
	}
	if len(kept)+len(duplicate) > 0 {
		status = "delivered"
	}
	var parts []string
	for _, part := range []struct {
		label  string
		values []string
	}{{"read the report from", kept}, {"already had the report from", duplicate}, {"refused", refused}} {
		if len(part.values) > 0 {
			parts = append(parts, part.label+" "+strings.Join(part.values, ", "))
		}
	}
	if len(parts) > 0 {
		outcome = strings.Join(parts, "; ")
	}
	if outcome == "" {
		outcome = dmarc.ErrNoReport.Error()
	}
	if s.messageTrace == nil {
		return
	}
	headers := model.ParseItemHeaders(mail.Message)
	now := time.Now().UTC()
	for index, recipient := range mail.Recipients {
		record := messagetrace.Record{QueueID: mail.CorrelationID + "-dmarc-report-" + strconv.Itoa(index+1), CorrelationID: mail.CorrelationID,
			Kind: "dmarc-report", Direction: "inbound", EnvelopeSender: mail.EnvelopeSender, Recipient: recipient,
			MessageID: headers["Message-Id"], Subject: headers["Subject"]}
		event := messagetrace.Event{Time: now, Stage: "dmarc-report", Status: status, Destination: mail.RemoteIP, Response: "DMARC report address: " + outcome}
		if err := s.messageTrace.Record(ctx, record, event); err != nil {
			log.Error("record DMARC report trace", "recipient", recipient, "error", err)
		}
	}
}

// hostedReportDomain reports whether a report's policy domain is hosted or
// is a subdomain of a hosted domain.
func (s *server) hostedReportDomain(ctx context.Context, domain string) (bool, error) {
	for candidate := domain; strings.Contains(candidate, "."); {
		hosted, err := s.isHostedDomain(ctx, candidate)
		if err != nil || hosted {
			return hosted, err
		}
		_, candidate, _ = strings.Cut(candidate, ".")
	}
	return false, nil
}

// cleanupDMARCReports removes received reports past their retention.
func (s *server) cleanupDMARCReports() {
	if s.dmarcReports == nil {
		return
	}
	before := time.Now().UTC().AddDate(0, 0, -int(s.delivery.dmarcReportRetentionDays.Load()))
	removed, err := s.dmarcReports.CleanupBefore(s.ctx, before)
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Error("cleanup received DMARC reports", "error", err)
	} else if removed > 0 {
		log.Info("received DMARC reports cleanup", "removed", removed)
	}
}
