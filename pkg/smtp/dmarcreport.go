package smtp

import (
	"context"
	"slices"
)

// ReportMail is an accepted transaction addressed to DMARC report addresses.
// The message is never delivered to them; it is read for the aggregate
// reports it carries.
type ReportMail struct {
	CorrelationID  string
	RemoteIP       string
	EnvelopeSender string
	// Recipients are the report addresses the message was sent to.
	Recipients []string
	Message    []byte
}

// isReportAddress reports whether the recipient addr receives DMARC
// aggregate reports.
func (s *Session) isReportAddress(addr string) (bool, error) {
	if s.cfg.Delivery == nil || s.cfg.Delivery.IsReportAddress == nil {
		return false, nil
	}
	return s.cfg.Delivery.IsReportAddress(s.ctx, addr)
}

// reportRecipient reports whether the accepted recipient addr is a DMARC
// report address.
func (s *Session) reportRecipient(addr string) bool {
	_, report := s.reportRecipients[addr]
	return report
}

// onlyUndeliveredRecipients reports whether every recipient of the
// transaction is a spamtrap or a report address, so no mailbox receives the
// message. Such a transaction is accepted whatever its spam score or
// attachments: nothing reaches a user, and reporters must not see their
// reports refused.
func (s *Session) onlyUndeliveredRecipients() bool {
	return len(s.recipients) > 0 && !slices.ContainsFunc(s.recipients, func(addr string) bool {
		return !s.spamtrapRecipient(addr) && !s.reportRecipient(addr)
	})
}

// reportAction returns the post-commit action that hands the message to the
// DMARC report reader. ok is false when the transaction addressed no report
// address.
func (s *Session) reportAction(headers map[string]string, body []byte) (action func(), ok bool) {
	if len(s.reportRecipients) == 0 || s.cfg.Delivery.RecordReport == nil {
		return nil, false
	}
	mail := ReportMail{CorrelationID: s.deliveryCorrelationID, RemoteIP: extractRemoteIP(s.conn), EnvelopeSender: s.envelopeSender,
		Message: s.composeMessage(headers, body)}
	for _, addr := range s.recipients {
		if s.reportRecipient(addr) {
			mail.Recipients = append(mail.Recipients, addr)
		}
	}
	record := s.cfg.Delivery.RecordReport
	logger.Info("smtp: DMARC report mail accepted", "session", s.id, "ip", mail.RemoteIP, "sender", mail.EnvelopeSender, "recipients", len(mail.Recipients))
	return func() { record(context.Background(), mail) }, true
}
