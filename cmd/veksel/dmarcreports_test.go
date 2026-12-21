package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lkarlslund/veksel/pkg/config"
	"github.com/lkarlslund/veksel/pkg/dmarc"
	"github.com/lkarlslund/veksel/pkg/messagetrace"
	"github.com/lkarlslund/veksel/pkg/queue"
	"github.com/lkarlslund/veksel/pkg/smtp"
)

func TestDMARCReportAddressesApplyLiveAndOverrideAliases(t *testing.T) {
	s := liveAddressingServer(t)
	is := func(address string) bool {
		t.Helper()
		report, err := s.isDMARCReportAddress(s.ctx, address)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	if is("dmarc@example.test") {
		t.Fatal("report address matched before any was configured")
	}
	// A real address is taken over: mail to it is read as reports.
	patchAndApply(t, s, map[string]any{"dmarc_report_addresses": []string{"dmarc", "Reports@Example.test", "alice"}})
	if status := applyState(t, s, "dmarc_report_addresses"); status.State != config.ApplyEffective || status.RestartRequired {
		t.Fatalf("apply state = %+v", status)
	}
	for address, want := range map[string]bool{"dmarc@example.test": true, "DMARC@example.test": true, "reports@example.test": true,
		"alice@example.test": true, "dmarc@unhosted.test": false, "bob@example.test": false} {
		if got := is(address); got != want {
			t.Errorf("isDMARCReportAddress(%s) = %t, want %t", address, got, want)
		}
	}
	patchAndApply(t, s, map[string]any{"dmarc_report_addresses": []string{"dmarc@unhosted.test"}})
	if status := applyState(t, s, "dmarc_report_addresses"); status.State != config.ApplyFailed {
		t.Fatalf("unhosted address: apply state = %+v, want failed", status)
	}
	if !is("dmarc@example.test") {
		t.Fatal("refused list replaced the previous one")
	}
}

const reportXML = `<?xml version="1.0"?><feedback><report_metadata><org_name>receiver.example</org_name><email>noreply@receiver.example</email>
<report_id>r-1</report_id><date_range><begin>1765756800</begin><end>1765843199</end></date_range></report_metadata>
<policy_published><domain>%s</domain><adkim>r</adkim><aspf>r</aspf><p>none</p></policy_published>
<record><row><source_ip>192.0.2.10</source_ip><count>4</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>%[1]s</header_from></identifiers><auth_results><dkim><domain>%[1]s</domain><result>pass</result></dkim><spf><domain>%[1]s</domain><result>softfail</result></spf></auth_results></record></feedback>`

func reportMessage(domain string) []byte {
	return []byte("Message-ID: <report-" + domain + "@receiver.example>\r\nFrom: noreply@receiver.example\r\nTo: dmarc@example.test\r\nSubject: Report domain: " + domain +
		"\r\nContent-Type: text/xml\r\n\r\n" + fmt.Sprintf(reportXML, domain) + "\r\n")
}

func TestDMARCReportMailIsStoredForHostedDomainsAndTraced(t *testing.T) {
	s := liveAddressingServer(t)
	var err error
	if s.messageTrace, err = messagetrace.New(s.ctx, s.ts.Store()); err != nil {
		t.Fatal(err)
	}
	if s.dmarcReports, err = dmarc.NewReceivedReports(s.ctx, s.ts.Store()); err != nil {
		t.Fatal(err)
	}
	deliver := func(id, domain string) messagetrace.Record {
		t.Helper()
		s.recordDMARCReport(s.ctx, smtp.ReportMail{CorrelationID: id, RemoteIP: "198.51.100.4", EnvelopeSender: "bounces@receiver.example",
			Recipients: []string{"dmarc@example.test"}, Message: reportMessage(domain)})
		record, err := s.messageTrace.Get(s.ctx, id+"-dmarc-report-1")
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	if record := deliver("smtp-1", "mail.example.test"); record.Kind != "dmarc-report" || record.Status != "delivered" ||
		!strings.Contains(record.Events[0].Response, "read the report from receiver.example about mail.example.test") {
		t.Fatalf("trace = %+v", record)
	}
	if record := deliver("smtp-2", "mail.example.test"); !strings.Contains(record.Events[0].Response, "already had the report") {
		t.Fatalf("duplicate trace = %+v", record)
	}
	if record := deliver("smtp-3", "elsewhere.test"); record.Status != "discarded" || !strings.Contains(record.Events[0].Response, "not hosted here") {
		t.Fatalf("unhosted trace = %+v", record)
	}
	reports, err := s.dmarcReports.Since(s.ctx, time.Time{})
	if err != nil || len(reports) != 1 || reports[0].Policy.Domain != "mail.example.test" || reports[0].Recipient != "dmarc@example.test" || len(reports[0].Records) != 1 {
		t.Fatalf("stored = %+v, err = %v", reports, err)
	}
}

func TestQueuedMailToAReportAddressIsReadAsReports(t *testing.T) {
	s := liveAddressingServer(t)
	var err error
	if s.messageTrace, err = messagetrace.New(s.ctx, s.ts.Store()); err != nil {
		t.Fatal(err)
	}
	if s.dmarcReports, err = dmarc.NewReceivedReports(s.ctx, s.ts.Store()); err != nil {
		t.Fatal(err)
	}
	patchAndApply(t, s, map[string]any{"dmarc_report_addresses": []string{"dmarc"}})
	// The report this server sends about its own domain to that domain's
	// rua= address is queued locally, not received over SMTP.
	err = s.deliver(s.ctx, &queue.Message{ID: "q-1", EnvelopeSender: "dmarc@example.test", Recipient: "dmarc@example.test", Content: reportMessage("example.test")})
	if err != nil {
		t.Fatalf("deliver = %v", err)
	}
	reports, err := s.dmarcReports.Since(s.ctx, time.Time{})
	if err != nil || len(reports) != 1 || reports[0].Policy.Domain != "example.test" {
		t.Fatalf("stored = %+v, err = %v", reports, err)
	}
	if record, err := s.messageTrace.Get(s.ctx, "q-1-dmarc-report-1"); err != nil || record.Status != "delivered" {
		t.Fatalf("trace = %+v, err = %v", record, err)
	}
}
