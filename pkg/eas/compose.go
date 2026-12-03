package eas

import (
	"bytes"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/service"
)

// maxSentClientIDs bounds the remembered SendMail ClientIds that let a
// retried submission be recognized instead of sent twice.
const maxSentClientIDs = 64

// statusMessagePreviouslySent is MS-ASCMD 2.2.2 status 118.
const statusMessagePreviouslySent = "118"

// outgoing is one message submission parsed from SendMail, SmartReply or
// SmartForward in either the WBXML (14.0+) or plain MIME (12.1) form.
type outgoing struct {
	clientID    string
	mime        []byte
	replaceMIME bool
	sourceItem  string
	sourceLong  string
}

func parseOutgoing(command *commandContext, root string) (outgoing, string) {
	if command.raw != nil {
		return outgoing{mime: command.raw, sourceItem: command.line.ItemID, sourceLong: command.line.LongID}, ""
	}
	request := command.request
	if request == nil || request.Tag != root {
		return outgoing{}, statusInvalidContent
	}
	message := outgoing{clientID: childText(request, "ClientId"), replaceMIME: request.Child("ReplaceMime") != nil}
	if node := request.Child("MIME"); node != nil {
		message.mime = node.Opaque
		if message.mime == nil {
			message.mime = []byte(node.Text)
		}
	}
	if source := request.Child("Source"); source != nil {
		message.sourceItem = childText(source, "ItemId")
		message.sourceLong = childText(source, "LongId")
	}
	if len(message.mime) == 0 {
		return outgoing{}, statusInvalidMIME
	}
	return message, ""
}

func (h *Handler) sendMail(command *commandContext) (*Node, error) {
	message, status := parseOutgoing(command, "SendMail")
	if status != "" {
		return statusResponse("SendMail", status), nil
	}
	return h.submitOutgoing(command, "SendMail", message, message.mime)
}

func (h *Handler) submitOutgoing(command *commandContext, root string, message outgoing, raw []byte) (*Node, error) {
	if h.submit == nil {
		return statusResponse(root, statusMailSubmissionFailed), nil
	}
	if message.clientID != "" && slices.Contains(command.state.SentClientIDs, message.clientID) {
		return statusResponse(root, statusMessagePreviouslySent), nil
	}
	prepared, err := h.prepareOutgoing(command, raw)
	if err != nil {
		return statusResponse(root, statusInvalidMIME), nil
	}
	if err := h.submit(command.ctx, command.userID, prepared); err != nil {
		if service.IsTemporarilyUnavailable(err) {
			return statusResponse(root, statusServerErrorRetry), nil
		}
		return statusResponse(root, statusMailSubmissionFailed), nil
	}
	if message.clientID != "" {
		command.state.SentClientIDs = append(command.state.SentClientIDs, message.clientID)
		if excess := len(command.state.SentClientIDs) - maxSentClientIDs; excess > 0 {
			command.state.SentClientIDs = command.state.SentClientIDs[excess:]
		}
	}
	return nil, nil
}

// prepareOutgoing completes a client message: a From address when the
// client left it to the server, and Date and Message-ID when absent.
func (h *Handler) prepareOutgoing(command *commandContext, raw []byte) ([]byte, error) {
	var from *mail.Address
	if profile := h.profile(command); profile.primary() != "" {
		from = &mail.Address{Name: profile.DisplayName, Address: profile.primary()}
	}
	return service.CompleteOutgoing(raw, from)
}

func (h *Handler) smartSend(command *commandContext) (*Node, error) {
	root := command.line.Command
	message, status := parseOutgoing(command, root)
	if status != "" {
		return statusResponse(root, status), nil
	}
	sourceID := firstNonEmpty(message.sourceItem, message.sourceLong)
	itemID, err := decodeServerID(sourceID, "i:")
	if err != nil {
		return statusResponse(root, statusItemNotFound), nil
	}
	source, err := h.space.GetItem(command.ctx, command.access, itemID)
	if err != nil {
		return statusResponse(root, statusItemNotFound), nil
	}
	reply := root == "SmartReply"
	raw := message.mime
	if reply {
		raw = service.AddThreadingHeaders(raw, source.Data)
	}
	if !message.replaceMIME {
		if composed, composeErr := service.AppendOriginal(raw, source, !reply); composeErr == nil {
			raw = composed
		}
	}
	response, err := h.submitOutgoing(command, root, message, raw)
	if err != nil || response != nil {
		return response, err
	}
	flag := model.FlagAnswered
	if !reply {
		flag = "$Forwarded"
	}
	if !hasFlag(source.Flags, flag) {
		if _, flagErr := h.space.SetFlags(command.ctx, command.access, source.ID, setFlag(source.Flags, flag, true)); flagErr == nil {
			// The flag change reaches the device through the journal.
			_ = flagErr
		}
	}
	return nil, nil
}

// draftFromEAS renders 16.0 draft ApplicationData as a MIME message,
// keeping the attachments of the draft it replaces.
func (h *Handler) draftFromEAS(command *commandContext, existing []byte, data *Node) ([]byte, map[string]string, error) {
	profile := h.profile(command)
	headers := map[string]string{}
	var output bytes.Buffer
	write := func(name, value string) {
		if value = strings.TrimSpace(value); value != "" {
			output.WriteString(name + ": " + mime.QEncoding.Encode("utf-8", value) + "\r\n")
			headers[name] = value
		}
	}
	if profile.primary() != "" {
		output.WriteString("From: " + (&mail.Address{Name: profile.DisplayName, Address: profile.primary()}).String() + "\r\n")
	}
	output.WriteString("To: " + childText(data, "To") + "\r\n")
	if cc := childText(data, "Cc"); cc != "" {
		output.WriteString("Cc: " + cc + "\r\n")
	}
	if bcc := childText(data, "Bcc"); bcc != "" {
		output.WriteString("Bcc: " + bcc + "\r\n")
	}
	write("Subject", childText(data, "Subject"))
	switch childText(data, "Importance") {
	case "0":
		write("Importance", "low")
	case "2":
		write("Importance", "high")
	}
	output.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\n")
	mediaType, content := "text/plain", ""
	if body := data.Child("Body"); body != nil {
		content = nodeValue(body.Child("Data"))
		if childText(body, "Type") == "2" {
			mediaType = "text/html"
		}
	}
	var encoded bytes.Buffer
	writer := quotedprintable.NewWriter(&encoded)
	_, _ = writer.Write([]byte(content))
	_ = writer.Close()
	var attachments []service.RawPart
	if existing != nil {
		attachments, _ = service.AttachmentParts(existing)
	}
	if len(attachments) == 0 {
		output.WriteString("Content-Type: " + mediaType + "; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		output.Write(encoded.Bytes())
		return output.Bytes(), headers, nil
	}
	var mixed bytes.Buffer
	multi := multipart.NewWriter(&mixed)
	part, _ := multi.CreatePart(textproto.MIMEHeader{"Content-Type": {mediaType + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
	_, _ = part.Write(encoded.Bytes())
	for _, attachment := range attachments {
		part, _ := multi.CreatePart(attachment.Header)
		_, _ = part.Write(attachment.Body)
	}
	_ = multi.Close()
	output.WriteString("Content-Type: multipart/mixed; boundary=\"" + multi.Boundary() + "\"\r\n\r\n")
	output.Write(mixed.Bytes())
	return output.Bytes(), headers, nil
}
