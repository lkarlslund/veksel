// Package dmarc evaluates DMARC policy (RFC 7489), records and sends
// aggregate reports for received mail, and reads the aggregate reports other
// receivers send about the hosted domains.
//
// Aggregate reports are XML documents (RFC 7489 Appendix C, RFC 9990) that a
// receiving mail system sends to the address in a domain's rua= tag,
// summarizing the mail it saw claiming to be from that domain.
package dmarc

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	logpkg "github.com/lkarlslund/veksel/pkg/log"
)

var log = logpkg.For(logpkg.ModuleDMARC)

// Bounds applied to a received report so one hostile document cannot grow
// the store without limit.
const (
	maxReceivedRecords     = 20000
	maxReceivedAuthResults = 20
	maxReceivedReasons     = 5
	maxReceivedErrors      = 10
	maxReceivedText        = 255
)

// feedback is the XML document of an aggregate report. Element names are
// matched in any namespace: RFC 7489 reports carry none or
// http://dmarc.org/dmarc-xml/0.1, RFC 9990 reports
// urn:ietf:params:xml:ns:dmarc-2.0.
type feedback struct {
	XMLName  xml.Name `xml:"feedback"`
	Metadata struct {
		OrgName          string   `xml:"org_name"`
		Email            string   `xml:"email"`
		ExtraContactInfo string   `xml:"extra_contact_info"`
		ReportID         string   `xml:"report_id"`
		Begin            string   `xml:"date_range>begin"`
		End              string   `xml:"date_range>end"`
		Errors           []string `xml:"error"`
	} `xml:"report_metadata"`
	Policy struct {
		Domain string `xml:"domain"`
		ADKIM  string `xml:"adkim"`
		ASPF   string `xml:"aspf"`
		P      string `xml:"p"`
		SP     string `xml:"sp"`
		NP     string `xml:"np"`
		Pct    string `xml:"pct"`
	} `xml:"policy_published"`
	Records []struct {
		Row struct {
			SourceIP  string `xml:"source_ip"`
			Count     string `xml:"count"`
			Evaluated struct {
				Disposition string `xml:"disposition"`
				DKIM        string `xml:"dkim"`
				SPF         string `xml:"spf"`
				Reasons     []struct {
					Type    string `xml:"type"`
					Comment string `xml:"comment"`
				} `xml:"reason"`
			} `xml:"policy_evaluated"`
		} `xml:"row"`
		Identifiers struct {
			EnvelopeTo   string `xml:"envelope_to"`
			EnvelopeFrom string `xml:"envelope_from"`
			HeaderFrom   string `xml:"header_from"`
		} `xml:"identifiers"`
		AuthResults struct {
			DKIM []struct {
				Domain   string `xml:"domain"`
				Selector string `xml:"selector"`
				Result   string `xml:"result"`
			} `xml:"dkim"`
			SPF []struct {
				Domain string `xml:"domain"`
				Scope  string `xml:"scope"`
				Result string `xml:"result"`
			} `xml:"spf"`
		} `xml:"auth_results"`
	} `xml:"record"`
}

// PublishedPolicy is the DMARC record the reporter found for the domain.
type PublishedPolicy struct {
	Domain string `json:"domain"`
	ADKIM  string `json:"adkim,omitempty"`
	ASPF   string `json:"aspf,omitempty"`
	P      string `json:"p,omitempty"`
	SP     string `json:"sp,omitempty"`
	NP     string `json:"np,omitempty"`
	Pct    int    `json:"pct,omitempty"`
}

// ParsedReport is a received aggregate report, normalized and bounded.
type ParsedReport struct {
	OrgName          string          `json:"org_name"`
	Email            string          `json:"email,omitempty"`
	ExtraContactInfo string          `json:"extra_contact_info,omitempty"`
	ReportID         string          `json:"report_id"`
	Begin            time.Time       `json:"begin"`
	End              time.Time       `json:"end"`
	Errors           []string        `json:"errors,omitempty"`
	Policy           PublishedPolicy `json:"policy"`
	Records          []ParsedRecord  `json:"records"`
	// SkippedRecords counts records left out: past the record bound or with
	// an unusable source address.
	SkippedRecords int `json:"skipped_records,omitempty"`
}

// ParsedRecord is one row of a received report: the messages one source sent
// with the same identifiers and authentication results.
type ParsedRecord struct {
	SourceIP     string                `json:"source_ip"`
	Count        int64                 `json:"count"`
	Disposition  string                `json:"disposition"`
	DKIM         string                `json:"dkim"`
	SPF          string                `json:"spf"`
	Reasons      []string              `json:"reasons,omitempty"`
	HeaderFrom   string                `json:"header_from"`
	EnvelopeFrom string                `json:"envelope_from,omitempty"`
	EnvelopeTo   string                `json:"envelope_to,omitempty"`
	DKIMResults  []AggregateAuthResult `json:"dkim_results,omitempty"`
	SPFResults   []AggregateAuthResult `json:"spf_results,omitempty"`
}

// Pass reports whether the reporter evaluated these messages as passing
// DMARC: an aligned DKIM or SPF pass.
func (r ParsedRecord) Pass() bool { return r.DKIM == "pass" || r.SPF == "pass" }

// Parse reads an aggregate report XML document.
func Parse(data []byte) (*ParsedReport, error) {
	var document feedback
	if err := xml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("read DMARC aggregate report: %w", err)
	}
	metadata, policy := document.Metadata, document.Policy
	report := &ParsedReport{
		OrgName:          text(metadata.OrgName),
		Email:            text(metadata.Email),
		ExtraContactInfo: text(metadata.ExtraContactInfo),
		ReportID:         text(metadata.ReportID),
		Policy: PublishedPolicy{Domain: domainText(policy.Domain), ADKIM: lowerText(policy.ADKIM), ASPF: lowerText(policy.ASPF),
			P: lowerText(policy.P), SP: lowerText(policy.SP), NP: lowerText(policy.NP)},
	}
	if pct, err := strconv.Atoi(strings.TrimSpace(policy.Pct)); err == nil && pct >= 0 && pct <= 100 {
		report.Policy.Pct = pct
	}
	begin, beginErr := unixTime(metadata.Begin)
	end, endErr := unixTime(metadata.End)
	if beginErr != nil || endErr != nil {
		return nil, errors.New("DMARC aggregate report has no valid date range")
	}
	report.Begin, report.End = begin, end
	for _, message := range metadata.Errors {
		if len(report.Errors) == maxReceivedErrors {
			break
		}
		if message = text(message); message != "" {
			report.Errors = append(report.Errors, message)
		}
	}
	for _, record := range document.Records {
		if len(report.Records) == maxReceivedRecords {
			report.SkippedRecords++
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(record.Row.SourceIP))
		count, err := strconv.ParseInt(strings.TrimSpace(record.Row.Count), 10, 64)
		if ip == nil || err != nil || count < 0 {
			report.SkippedRecords++
			continue
		}
		evaluated := record.Row.Evaluated
		parsed := ParsedRecord{SourceIP: ip.String(), Count: count, Disposition: lowerText(evaluated.Disposition),
			DKIM: lowerText(evaluated.DKIM), SPF: lowerText(evaluated.SPF), HeaderFrom: domainText(record.Identifiers.HeaderFrom),
			EnvelopeFrom: domainText(record.Identifiers.EnvelopeFrom), EnvelopeTo: domainText(record.Identifiers.EnvelopeTo)}
		for _, reason := range evaluated.Reasons {
			if len(parsed.Reasons) == maxReceivedReasons {
				break
			}
			if value := strings.TrimSpace(lowerText(reason.Type) + " " + text(reason.Comment)); value != "" {
				parsed.Reasons = append(parsed.Reasons, value)
			}
		}
		for _, result := range record.AuthResults.DKIM {
			if len(parsed.DKIMResults) < maxReceivedAuthResults {
				parsed.DKIMResults = append(parsed.DKIMResults, AggregateAuthResult{Domain: domainText(result.Domain), Selector: text(result.Selector), Result: lowerText(result.Result)})
			}
		}
		for _, result := range record.AuthResults.SPF {
			if len(parsed.SPFResults) < maxReceivedAuthResults {
				parsed.SPFResults = append(parsed.SPFResults, AggregateAuthResult{Domain: domainText(result.Domain), Selector: lowerText(result.Scope), Result: lowerText(result.Result)})
			}
		}
		report.Records = append(report.Records, parsed)
	}
	return report, nil
}

// Validate checks that the report identifies its reporter, report, domain
// and period.
func (p *ParsedReport) Validate() error {
	switch {
	case p.OrgName == "":
		return errors.New("DMARC aggregate report has no org_name")
	case p.ReportID == "":
		return errors.New("DMARC aggregate report has no report_id")
	case p.Policy.Domain == "":
		return errors.New("DMARC aggregate report has no policy domain")
	case p.End.Before(p.Begin):
		return errors.New("DMARC aggregate report ends before it begins")
	}
	return nil
}

// Messages returns the number of messages the report covers.
func (p *ParsedReport) Messages() (total, failed int64) {
	for _, record := range p.Records {
		total += record.Count
		if !record.Pass() {
			failed += record.Count
		}
	}
	return total, failed
}

// unixTime reads a date_range bound in seconds since the epoch.
func unixTime(value string) (time.Time, error) {
	seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || seconds < 0 || seconds > 1<<35 {
		return time.Time{}, errors.New("invalid timestamp")
	}
	return time.Unix(seconds, 0).UTC(), nil
}

// text trims a value and bounds its length.
func text(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > maxReceivedText {
		value = strings.ToValidUTF8(value[:maxReceivedText], "")
	}
	return value
}

func lowerText(value string) string { return strings.ToLower(text(value)) }

func domainText(value string) string { return strings.TrimSuffix(lowerText(value), ".") }
