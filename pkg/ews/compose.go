package ews

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/service"
)

// composed is a message built from a CreateItem item. source is the
// message a ReplyToItem, ReplyAllToItem or ForwardItem answers.
type composed struct {
	data    []byte
	headers map[string]string
	source  *model.Item
	forward bool
}

// composeItem builds the RFC 5322 message of a CreateItem Message,
// ReplyToItem, ReplyAllToItem or ForwardItem. Like Exchange, it stamps the
// account's primary address as From when the item names no sender, so
// clients may leave the sender to the server. MIME content that is only
// saved, such as an imported message, is kept verbatim.
func (h *Handler) composeItem(ctx context.Context, access service.AccessContext, input *node, sending bool) (composed, error) {
	profile := h.loadProfile(ctx, access.Actor.ID)
	self := profile.sender()
	if encoded := input.descendantText("MimeContent"); encoded != "" {
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return composed{}, fmt.Errorf("invalid MIME content: %w", err)
		}
		if sending {
			if data, err = service.CompleteOutgoing(data, self); err != nil {
				return composed{}, err
			}
		}
		return composed{data: data, headers: model.ParseItemHeaders(data)}, nil
	}
	message := outgoingMessage{
		from:       firstMailbox(ewsMailboxes(input.child("From")), self),
		to:         ewsMailboxes(input.child("ToRecipients")),
		cc:         ewsMailboxes(input.child("CcRecipients")),
		bcc:        ewsMailboxes(input.child("BccRecipients")),
		replyTo:    ewsMailboxes(input.child("ReplyTo")),
		subject:    textOf(input.child("Subject")),
		inReplyTo:  textOf(input.child("InReplyTo")),
		references: textOf(input.child("References")),
	}
	if message.from == nil && sending {
		return composed{}, errors.New("message has no From address and the account has no primary address")
	}
	importance, err := service.NormalizeMailImportance(service.MailImportance(textOf(input.child("Importance"))))
	if err != nil {
		return composed{}, err
	}
	message.importance = importance
	result := composed{}
	bodyNode := input.child("Body")
	switch input.Name.Local {
	case "ReplyToItem", "ReplyAllToItem", "ForwardItem":
		bodyNode = input.child("NewBodyContent")
		source, err := h.referencedItem(ctx, access, input)
		if err != nil {
			return composed{}, err
		}
		result.source, result.forward = &source, input.Name.Local == "ForwardItem"
		if err := message.answer(source, input.Name.Local, profile); err != nil {
			return composed{}, err
		}
	}
	if bodyNode != nil {
		if strings.EqualFold(bodyNode.attr("BodyType"), "HTML") {
			message.html = textOf(bodyNode)
		} else {
			message.text = textOf(bodyNode)
		}
	}
	data, err := message.build()
	if err != nil {
		return composed{}, err
	}
	if result.source != nil {
		if !result.forward {
			data = service.AddThreadingHeaders(data, result.source.Data)
		}
		if quoted, err := service.AppendOriginal(data, *result.source, result.forward); err == nil {
			data = quoted
		}
	}
	result.data, result.headers = data, model.ParseItemHeaders(data)
	return result, nil
}

// sender is the account's primary address with its display name, or nil.
func (p Profile) sender() *mail.Address {
	if p.primary() == "" {
		return nil
	}
	return &mail.Address{Name: p.DisplayName, Address: p.primary()}
}

// referencedItem loads the message a reply or forward answers.
func (h *Handler) referencedItem(ctx context.Context, access service.AccessContext, input *node) (model.Item, error) {
	reference := input.child("ReferenceItemId")
	if reference == nil || reference.attr("Id") == "" {
		return model.Item{}, errors.New("ReferenceItemId is required")
	}
	id, err := decodeID(reference.attr("Id"), "i:")
	if err != nil {
		return model.Item{}, errItemNotFound
	}
	return h.space.GetItem(ctx, access, id)
}

// markAnswered flags the original of a sent reply or forward, as Exchange
// does with its last verb.
func (h *Handler) markAnswered(ctx context.Context, access service.AccessContext, message composed) {
	if message.source == nil {
		return
	}
	flag := model.FlagAnswered
	if message.forward {
		flag = "$Forwarded"
	}
	if !hasFlag(message.source.Flags, flag) {
		_, _ = h.space.SetFlags(ctx, access, message.source.ID, setFlag(message.source.Flags, flag, true))
	}
}

type outgoingMessage struct {
	from                  *mail.Address
	to, cc, bcc, replyTo  []*mail.Address
	subject               string
	text, html            string
	importance            service.MailImportance
	inReplyTo, references string
}

// answer completes a reply or forward from its original: the subject with
// its prefix and, for a reply, the recipients. Recipients the client named
// are kept in addition, as Exchange does.
func (m *outgoingMessage) answer(source model.Item, verb string, profile Profile) error {
	header, _, err := service.SplitMessage(source.Data)
	if err != nil {
		return fmt.Errorf("read the original message: %w", err)
	}
	if m.subject == "" {
		prefix := "Re: "
		if verb == "ForwardItem" {
			prefix = "Fw: "
		}
		m.subject = answerSubject(prefix, model.DecodeHeaderValue(header.Get("Subject")))
	}
	if verb == "ForwardItem" {
		return nil
	}
	parse := func(name string) []*mail.Address {
		value := header.Get(name)
		if strings.TrimSpace(value) == "" {
			return nil
		}
		list, err := (&mail.AddressParser{WordDecoder: model.HeaderWordDecoder}).ParseList(value)
		if err != nil {
			return nil
		}
		return list
	}
	to := parse("Reply-To")
	if len(to) == 0 {
		to = parse("From")
	}
	var cc []*mail.Address
	if verb == "ReplyAllToItem" {
		to = append(to, parse("To")...)
		cc = parse("Cc")
	}
	seen := map[string]bool{}
	keep := func(list []*mail.Address, dropSelf bool) []*mail.Address {
		var out []*mail.Address
		for _, address := range list {
			key := strings.ToLower(address.Address)
			if seen[key] || dropSelf && profile.owns(key) {
				continue
			}
			seen[key] = true
			out = append(out, address)
		}
		return out
	}
	// Replying to one's own message goes back to its recipients, so only a
	// reply-all drops the account's addresses.
	dropSelf := verb == "ReplyAllToItem"
	m.to = keep(append(to, m.to...), dropSelf)
	m.cc = keep(append(cc, m.cc...), dropSelf)
	m.bcc = keep(m.bcc, false)
	return nil
}

// answerSubject prefixes subject unless it already carries the prefix.
func answerSubject(prefix, subject string) string {
	trimmed := strings.TrimSpace(subject)
	existing := []string{"re:"}
	if prefix == "Fw: " {
		existing = []string{"fw:", "fwd:"}
	}
	for _, candidate := range existing {
		if strings.HasPrefix(strings.ToLower(trimmed), candidate) {
			return trimmed
		}
	}
	return prefix + trimmed
}

// build renders the message with a text, or HTML and generated text, body.
func (m outgoingMessage) build() ([]byte, error) {
	contentType, body, err := service.BuildSubmissionMIME(m.text, m.html, nil)
	if err != nil {
		return nil, err
	}
	transfer := ""
	if strings.HasPrefix(contentType, "text/plain") {
		var encoded bytes.Buffer
		writer := quotedprintable.NewWriter(&encoded)
		_, _ = writer.Write(body)
		_ = writer.Close()
		body, transfer = encoded.Bytes(), "quoted-printable"
	}
	var out bytes.Buffer
	field := func(name, value string) {
		if value = strings.TrimSpace(strings.NewReplacer("\r", "", "\n", " ").Replace(value)); value != "" {
			out.WriteString(name + ": " + value + "\r\n")
		}
	}
	from := ""
	if m.from != nil {
		from = m.from.String()
	}
	field("From", from)
	field("To", addressList(m.to))
	field("Cc", addressList(m.cc))
	field("Bcc", addressList(m.bcc))
	field("Reply-To", addressList(m.replyTo))
	field("Subject", mime.QEncoding.Encode("utf-8", m.subject))
	field("Date", time.Now().Format(time.RFC1123Z))
	field("Message-ID", service.NewMessageID(from))
	field("In-Reply-To", m.inReplyTo)
	field("References", m.references)
	importance := map[string]string{}
	service.SetMailImportanceHeaders(importance, m.importance)
	for _, name := range []string{"Importance", "X-Priority", "Priority"} {
		field(name, importance[name])
	}
	field("MIME-Version", "1.0")
	field("Content-Type", contentType)
	field("Content-Transfer-Encoding", transfer)
	out.WriteString("\r\n")
	out.Write(body)
	return out.Bytes(), nil
}

func addressList(list []*mail.Address) string {
	values := make([]string, 0, len(list))
	for _, address := range list {
		values = append(values, address.String())
	}
	return strings.Join(values, ", ")
}

// ewsMailboxes returns the Mailbox entries of a recipient element such as
// ToRecipients, From or ReplyTo.
func ewsMailboxes(list *node) []*mail.Address {
	if list == nil {
		return nil
	}
	var out []*mail.Address
	list.walk(func(n *node) {
		if n.Name.Local != "Mailbox" {
			return
		}
		address := strings.TrimSpace(textOf(n.child("EmailAddress")))
		if address == "" {
			return
		}
		if parsed, err := mail.ParseAddress(address); err == nil {
			address = parsed.Address
		}
		out = append(out, &mail.Address{Name: strings.TrimSpace(textOf(n.child("Name"))), Address: address})
	})
	return out
}

func firstMailbox(list []*mail.Address, fallback *mail.Address) *mail.Address {
	if len(list) > 0 {
		return list[0]
	}
	return fallback
}

func textOf(n *node) string {
	if n == nil {
		return ""
	}
	return n.textOrEmpty()
}
