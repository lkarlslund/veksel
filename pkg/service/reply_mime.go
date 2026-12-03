package service

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/model"
	"golang.org/x/net/html"
)

// RawHeader is a parsed header block that keeps its original bytes.
type RawHeader struct {
	textproto.MIMEHeader
	Raw []byte
}

// SplitMessage separates the header block (including the blank line) from
// the body without re-encoding either.
func SplitMessage(raw []byte) (RawHeader, []byte, error) {
	reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	header, err := reader.ReadMIMEHeader()
	if err != nil && len(header) == 0 {
		return RawHeader{}, nil, err
	}
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	separator := 4
	if lf := bytes.Index(raw, []byte("\n\n")); lf >= 0 && (end < 0 || lf < end) {
		end, separator = lf, 2
	}
	if end < 0 {
		return RawHeader{MIMEHeader: header, Raw: raw}, nil, nil
	}
	return RawHeader{MIMEHeader: header, Raw: raw[:end+separator]}, raw[end+separator:], nil
}

// AddThreadingHeaders sets In-Reply-To and References from the original
// when the client did not.
func AddThreadingHeaders(raw, original []byte) []byte {
	header, body, err := SplitMessage(raw)
	if err != nil || header.Get("In-Reply-To") != "" {
		return raw
	}
	originalHeader, _, err := SplitMessage(original)
	if err != nil {
		return raw
	}
	messageID := strings.TrimSpace(originalHeader.Get("Message-Id"))
	if messageID == "" {
		return raw
	}
	references := strings.TrimSpace(strings.Join(strings.Fields(originalHeader.Get("References")+" "+messageID), " "))
	var output bytes.Buffer
	output.WriteString("In-Reply-To: " + messageID + "\r\n")
	if header.Get("References") == "" {
		output.WriteString("References: " + references + "\r\n")
	}
	output.Write(header.Raw)
	output.Write(body)
	return output.Bytes()
}

// AppendOriginal completes a reply or forward the server builds (EAS
// SmartReply and SmartForward without ReplaceMime, EWS ReplyToItem and
// ForwardItem): the original message's text is appended to the client's
// text and HTML bodies, and a forward also carries the original
// attachments.
func AppendOriginal(raw []byte, source model.Item, forward bool) ([]byte, error) {
	original, err := ProjectMIME(source.Data)
	if err != nil {
		return nil, err
	}
	text := original.Text
	if text == "" && original.HTML != "" {
		text = HTMLToText(original.HTML)
	}
	block := []string{"-----Original Message-----"}
	for _, name := range []string{"From", "Date", "To", "Cc", "Subject"} {
		if value := original.Headers[name]; value != "" {
			label := name
			if name == "Date" {
				label = "Sent"
			}
			block = append(block, label+": "+value)
		}
	}
	plain := "\r\n\r\n" + strings.Join(block, "\r\n") + "\r\n\r\n" + strings.ReplaceAll(text, "\n", "\r\n")
	htmlQuote := "<br><br><div>" + strings.ReplaceAll(html.EscapeString(strings.Join(block, "\n")), "\n", "<br>") + "</div><br>"
	if original.HTML != "" {
		htmlQuote += "<blockquote>" + original.HTML + "</blockquote>"
	} else {
		htmlQuote += "<blockquote>" + strings.ReplaceAll(html.EscapeString(text), "\n", "<br>") + "</blockquote>"
	}
	header, body, err := SplitMessage(raw)
	if err != nil {
		return nil, err
	}
	rewritten, err := appendToBodies(textproto.MIMEHeader(header.MIMEHeader), body, plain, htmlQuote, new(bool), new(bool), 0)
	if err != nil {
		return nil, err
	}
	var attachments []RawPart
	if !forward {
		attachments = nil
	} else {
		attachments, _ = AttachmentParts(source.Data)
	}
	outputHeader := filterHeader(header.Raw, rewritten.header)
	if len(attachments) == 0 {
		return append(outputHeader, rewritten.body...), nil
	}
	// Wrap the rewritten entity and the original attachments.
	var output bytes.Buffer
	writer := multipart.NewWriter(&output)
	inner := textproto.MIMEHeader{}
	for _, name := range []string{"Content-Type", "Content-Transfer-Encoding"} {
		if value := rewritten.header.Get(name); value != "" {
			inner.Set(name, value)
		}
	}
	if inner.Get("Content-Type") == "" {
		inner.Set("Content-Type", "text/plain; charset=utf-8")
	}
	part, _ := writer.CreatePart(inner)
	_, _ = part.Write(rewritten.body)
	for _, attachment := range attachments {
		part, _ := writer.CreatePart(attachment.Header)
		_, _ = part.Write(attachment.Body)
	}
	_ = writer.Close()
	mixed := textproto.MIMEHeader{}
	mixed.Set("Content-Type", "multipart/mixed; boundary=\""+writer.Boundary()+"\"")
	mixed.Del("Content-Transfer-Encoding")
	return append(filterHeader(header.Raw, mixed), output.Bytes()...), nil
}

// filterHeader rewrites the entity headers of a message header block while
// keeping every other header line verbatim.
func filterHeader(raw []byte, entity textproto.MIMEHeader) []byte {
	var output bytes.Buffer
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	skip := false
	for _, line := range lines {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !skip {
				output.WriteString(line + "\r\n")
			}
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		canonical := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name))
		skip = canonical == "Content-Type" || canonical == "Content-Transfer-Encoding"
		if !skip {
			output.WriteString(line + "\r\n")
		}
	}
	if output.Len() == 0 || !strings.Contains(strings.ToLower(output.String()), "mime-version:") {
		output.WriteString("MIME-Version: 1.0\r\n")
	}
	for _, name := range []string{"Content-Type", "Content-Transfer-Encoding"} {
		if value := entity.Get(name); value != "" {
			output.WriteString(name + ": " + value + "\r\n")
		}
	}
	output.WriteString("\r\n")
	return output.Bytes()
}

// RawPart is one MIME leaf with its header and still-encoded body.
type RawPart struct {
	Header textproto.MIMEHeader
	Body   []byte
}

type rewrittenEntity struct {
	header textproto.MIMEHeader
	body   []byte
}

// appendToBodies appends text to the first text/plain and html to the first
// text/html body part, recursing through multipart containers and leaving
// attachments untouched.
func appendToBodies(header textproto.MIMEHeader, body []byte, text, htmlText string, doneText, doneHTML *bool, depth int) (rewrittenEntity, error) {
	mediaType, params, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil || header.Get("Content-Type") == "" {
		mediaType, params = "text/plain", map[string]string{"charset": "us-ascii"}
	}
	disposition, _, _ := mime.ParseMediaType(header.Get("Content-Disposition"))
	if strings.EqualFold(disposition, "attachment") || depth > MaxMIMEDepth {
		return rewrittenEntity{header: header, body: body}, nil
	}
	switch {
	case strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "":
		reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		var output bytes.Buffer
		writer := multipart.NewWriter(&output)
		if err := writer.SetBoundary(params["boundary"]); err != nil {
			return rewrittenEntity{}, err
		}
		for {
			part, err := reader.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return rewrittenEntity{}, err
			}
			content, err := io.ReadAll(part)
			if err != nil {
				return rewrittenEntity{}, err
			}
			child, err := appendToBodies(part.Header, content, text, htmlText, doneText, doneHTML, depth+1)
			if err != nil {
				return rewrittenEntity{}, err
			}
			destination, err := writer.CreatePart(child.header)
			if err != nil {
				return rewrittenEntity{}, err
			}
			_, _ = destination.Write(child.body)
		}
		_ = writer.Close()
		return rewrittenEntity{header: header, body: output.Bytes()}, nil
	case mediaType == "text/plain" && !*doneText, mediaType == "text/html" && !*doneHTML:
		charset := strings.ToLower(params["charset"])
		if charset != "" && charset != "utf-8" && charset != "us-ascii" {
			return rewrittenEntity{header: header, body: body}, nil
		}
		decoded, err := io.ReadAll(model.TransferDecoder(bytes.NewReader(body), header.Get("Content-Transfer-Encoding")))
		if err != nil {
			return rewrittenEntity{header: header, body: body}, nil
		}
		content := string(decoded)
		if mediaType == "text/plain" {
			content += text
			*doneText = true
		} else {
			if index := strings.LastIndex(strings.ToLower(content), "</body>"); index >= 0 {
				content = content[:index] + htmlText + content[index:]
			} else {
				content += htmlText
			}
			*doneHTML = true
		}
		var encoded bytes.Buffer
		writer := quotedprintable.NewWriter(&encoded)
		_, _ = writer.Write([]byte(content))
		_ = writer.Close()
		updated := textproto.MIMEHeader{}
		for key, values := range header {
			updated[key] = slices.Clone(values)
		}
		params["charset"] = "utf-8"
		updated.Set("Content-Type", mime.FormatMediaType(mediaType, params))
		updated.Set("Content-Transfer-Encoding", "quoted-printable")
		return rewrittenEntity{header: updated, body: encoded.Bytes()}, nil
	}
	return rewrittenEntity{header: header, body: body}, nil
}

// AttachmentParts returns the raw attachment leaves of a message.
func AttachmentParts(data []byte) ([]RawPart, error) {
	header, body, err := SplitMessage(data)
	if err != nil {
		return nil, err
	}
	var parts []RawPart
	var walk func(textproto.MIMEHeader, []byte, int)
	walk = func(header textproto.MIMEHeader, body []byte, depth int) {
		mediaType, params, _ := mime.ParseMediaType(header.Get("Content-Type"))
		if depth > MaxMIMEDepth || len(parts) >= MaxMIMEParts {
			return
		}
		if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" {
			reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
			for {
				part, err := reader.NextRawPart()
				if err != nil {
					return
				}
				content, err := io.ReadAll(part)
				if err != nil {
					return
				}
				walk(part.Header, content, depth+1)
			}
		}
		disposition, dispositionParams, _ := mime.ParseMediaType(header.Get("Content-Disposition"))
		named := dispositionParams["filename"] != "" || params["name"] != ""
		if depth > 0 && (strings.EqualFold(disposition, "attachment") || named || !strings.HasPrefix(mediaType, "text/") && !strings.HasPrefix(mediaType, "multipart/")) {
			parts = append(parts, RawPart{Header: header, Body: body})
		}
	}
	walk(header.MIMEHeader, body, 0)
	return parts, nil
}

// CompleteOutgoing adds the header fields a client may leave to the
// server: From (from), Date and Message-ID. A message without From is
// refused when from is nil.
func CompleteOutgoing(raw []byte, from *mail.Address) ([]byte, error) {
	header, body, err := SplitMessage(raw)
	if err != nil {
		return nil, err
	}
	var additions []string
	sender := header.Get("From")
	if sender == "" {
		if from == nil || from.Address == "" {
			return nil, fmt.Errorf("message has no From address")
		}
		sender = from.String()
		additions = append(additions, "From: "+sender)
	}
	if header.Get("Date") == "" {
		additions = append(additions, "Date: "+time.Now().Format(time.RFC1123Z))
	}
	if header.Get("Message-Id") == "" {
		additions = append(additions, "Message-ID: "+NewMessageID(sender))
	}
	if len(additions) == 0 {
		return raw, nil
	}
	var output bytes.Buffer
	for _, line := range additions {
		output.WriteString(line + "\r\n")
	}
	output.Write(header.Raw)
	output.Write(body)
	return output.Bytes(), nil
}

// NewMessageID returns a random Message-ID in the domain of the sender
// address, or in veksel.invalid when it has none.
func NewMessageID(sender string) string {
	domain := "veksel.invalid"
	if address, err := mail.ParseAddress(sender); err == nil {
		if _, host, ok := strings.Cut(address.Address, "@"); ok && host != "" {
			domain = host
		}
	}
	token := make([]byte, 12)
	_, _ = rand.Read(token)
	return "<" + hex.EncodeToString(token) + "@" + domain + ">"
}
