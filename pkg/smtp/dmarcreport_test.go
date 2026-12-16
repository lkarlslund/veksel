package smtp

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/lkarlslund/veksel/pkg/spam"
)

type recordedReports struct {
	mu    sync.Mutex
	mails []ReportMail
}

func (r *recordedReports) record(_ context.Context, mail ReportMail) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mails = append(r.mails, mail)
}

func (r *recordedReports) snapshot() []ReportMail {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.mails)
}

// reportDelivery treats dmarc@example.test as a report address. The address
// also resolves as an ordinary recipient, as an alias with the same address
// would, and must still never be delivered.
func reportDelivery(queue *recordingSystemQueue, reports *recordedReports) *Delivery {
	delivery := spamTestDelivery(queue, nil)
	delivery.IsReportAddress = func(_ context.Context, address string) (bool, error) { return address == "dmarc@example.test", nil }
	delivery.RecordReport = reports.record
	return delivery
}

func TestDMARCReportMailIsReadNotDelivered(t *testing.T) {
	queue, reports := &recordingSystemQueue{}, &recordedReports{}
	// A score that would reject the message does not refuse a reporter.
	rejecting := fixedSpamChecker{spam.Result{Score: 50, Action: spam.ActionReject, Thresholds: spam.DefaultThresholds()}}
	c := makeTestServer(t, &Config{ServerName: "test.veksel", Spam: rejecting, Delivery: reportDelivery(queue, reports)})
	sendSpamtrapTransaction(t, c, "dmarc@example.test")

	if len(queue.messages) != 0 {
		t.Fatalf("report mail was queued: %#v", queue.messages)
	}
	mails := reports.snapshot()
	if len(mails) != 1 || !slices.Equal(mails[0].Recipients, []string{"dmarc@example.test"}) || mails[0].EnvelopeSender != "spammer@remote.test" ||
		mails[0].CorrelationID == "" || !strings.Contains(string(mails[0].Message), "\r\n\r\nbody\r\n") {
		t.Fatalf("reports = %#v", mails)
	}
}

func TestDMARCReportAddressBesideARealRecipient(t *testing.T) {
	queue, reports := &recordingSystemQueue{}, &recordedReports{}
	c := makeTestServer(t, &Config{ServerName: "test.veksel", Delivery: reportDelivery(queue, reports)})
	sendSpamtrapTransaction(t, c, "alice@example.test", "dmarc@example.test")

	if len(queue.messages) != 1 || queue.messages[0].Recipient != "alice@example.test" {
		t.Fatalf("queued = %#v, want only alice's copy", queue.messages)
	}
	if mails := reports.snapshot(); len(mails) != 1 || !slices.Equal(mails[0].Recipients, []string{"dmarc@example.test"}) {
		t.Fatalf("reports = %#v", mails)
	}
}
