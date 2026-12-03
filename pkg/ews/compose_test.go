package ews

import (
	"context"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"strings"
	"testing"

	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/service"
)

// composeHandler returns a handler whose submissions are captured and whose
// account alice has the primary address alice@example.test.
func composeHandler(t *testing.T) (*Handler, *service.FolderSpaceService, *[][]byte) {
	t.Helper()
	handler, space := testHandler(t)
	handler.profile = func(context.Context, string) (Profile, error) {
		return Profile{DisplayName: "Alice Example", Addresses: []string{"alice@example.test", "alias@example.test"}}, nil
	}
	var submitted [][]byte
	handler.submit = func(_ context.Context, _ string, raw []byte) error {
		submitted = append(submitted, append([]byte(nil), raw...))
		return nil
	}
	return handler, space, &submitted
}

func sendOne(t *testing.T, handler *Handler, submitted *[][]byte, item string) *mail.Message {
	t.Helper()
	response := ewsRequest(t, handler, `<m:CreateItem MessageDisposition="SendAndSaveCopy"><m:SavedItemFolderId><t:DistinguishedFolderId Id="sentitems"/></m:SavedItemFolderId><m:Items>`+item+`</m:Items></m:CreateItem>`)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `ResponseClass="Success"`) || len(*submitted) != 1 {
		t.Fatalf("status=%d submitted=%d body=%s", response.Code, len(*submitted), body)
	}
	message, err := mail.ReadMessage(strings.NewReader(string((*submitted)[0])))
	if err != nil {
		t.Fatal(err)
	}
	return message
}

func addresses(t *testing.T, header mail.Header, name string) string {
	t.Helper()
	if header.Get(name) == "" {
		return ""
	}
	list, err := header.AddressList(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	values := make([]string, 0, len(list))
	for _, address := range list {
		values = append(values, address.Address)
	}
	return strings.Join(values, ",")
}

func sentText(t *testing.T, message *mail.Message) string {
	t.Helper()
	data, err := io.ReadAll(message.Body)
	if err != nil {
		t.Fatal(err)
	}
	raw := "Content-Type: " + message.Header.Get("Content-Type") + "\r\nContent-Transfer-Encoding: " + message.Header.Get("Content-Transfer-Encoding") + "\r\n\r\n" + string(data)
	projection, err := service.ProjectMIME([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return projection.Text
}

// A message without a sender is sent from the account's primary address,
// whatever its recipients are; Exchange does the same.
func TestCreateItemStampsSenderAndWritesRecipients(t *testing.T) {
	handler, _, submitted := composeHandler(t)
	message := sendOne(t, handler, submitted, `<t:Message><t:Subject>Tilbud på opgaven</t:Subject><t:Body BodyType="Text">Hej Bob,
vedlagt.</t:Body><t:ToRecipients><t:Mailbox><t:Name>Bob Example</t:Name><t:EmailAddress>bob@example.test</t:EmailAddress></t:Mailbox></t:ToRecipients><t:CcRecipients><t:Mailbox><t:EmailAddress>carol@example.test</t:EmailAddress></t:Mailbox></t:CcRecipients><t:BccRecipients><t:Mailbox><t:EmailAddress>dave@example.test</t:EmailAddress></t:Mailbox></t:BccRecipients></t:Message>`)
	from, err := mail.ParseAddress(message.Header.Get("From"))
	if err != nil || from.Address != "alice@example.test" || from.Name != "Alice Example" {
		t.Fatalf("From = %q (%v)", message.Header.Get("From"), err)
	}
	if got := addresses(t, message.Header, "To"); got != "bob@example.test" {
		t.Fatalf("To = %q", got)
	}
	if got := addresses(t, message.Header, "Cc"); got != "carol@example.test" {
		t.Fatalf("Cc = %q", got)
	}
	if got := addresses(t, message.Header, "Bcc"); got != "dave@example.test" {
		t.Fatalf("Bcc = %q", got)
	}
	if subject, _ := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject")); subject != "Tilbud på opgaven" {
		t.Fatalf("Subject = %q", subject)
	}
	if message.Header.Get("Date") == "" || !strings.HasSuffix(message.Header.Get("Message-Id"), "@example.test>") {
		t.Fatalf("Date %q Message-ID %q", message.Header.Get("Date"), message.Header.Get("Message-Id"))
	}
	if text := sentText(t, message); !strings.Contains(text, "Hej Bob,") || !strings.Contains(text, "vedlagt.") {
		t.Fatalf("body = %q", text)
	}
}

func TestCreateItemKeepsExplicitSenderAndHTMLBody(t *testing.T) {
	handler, _, submitted := composeHandler(t)
	message := sendOne(t, handler, submitted, `<t:Message><t:Subject>Hi</t:Subject><t:Body BodyType="HTML">&lt;p&gt;Hello &lt;b&gt;Bob&lt;/b&gt;&lt;/p&gt;</t:Body><t:ToRecipients><t:Mailbox><t:EmailAddress>bob@example.test</t:EmailAddress></t:Mailbox></t:ToRecipients><t:From><t:Mailbox><t:EmailAddress>alias@example.test</t:EmailAddress></t:Mailbox></t:From></t:Message>`)
	if got := addresses(t, message.Header, "From"); got != "alias@example.test" {
		t.Fatalf("From = %q", got)
	}
	if !strings.HasPrefix(message.Header.Get("Content-Type"), "multipart/alternative") {
		t.Fatalf("Content-Type = %q", message.Header.Get("Content-Type"))
	}
}

func seedOriginal(t *testing.T, space *service.FolderSpaceService) model.Item {
	t.Helper()
	access := service.UserAccess("alice", "test")
	inbox, err := space.GetFolderByPath(t.Context(), access, "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	raw := "From: Carol Example <carol@example.test>\r\nTo: alice@example.test, erin@example.test\r\nCc: dave@example.test\r\nSubject: =?Windows-1252?Q?M=F8de_i_morgen?=\r\nMessage-ID: <original@example.test>\r\nDate: Mon, 16 Nov 2026 09:00:00 +0100\r\n\r\nKan du komme kl. 10?\r\n"
	item, err := space.CreateItem(t.Context(), access, inbox.ID, service.ItemInput{Data: []byte(raw)})
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func TestReplyToItemTakesRecipientsFromTheOriginal(t *testing.T) {
	handler, space, submitted := composeHandler(t)
	original := seedOriginal(t, space)
	message := sendOne(t, handler, submitted, `<t:ReplyToItem><t:ReferenceItemId Id="`+encodeID("i:", original.ID)+`" ChangeKey="1"/><t:NewBodyContent BodyType="Text">Ja, det passer.</t:NewBodyContent></t:ReplyToItem>`)
	if got := addresses(t, message.Header, "From"); got != "alice@example.test" {
		t.Fatalf("From = %q", got)
	}
	if got := addresses(t, message.Header, "To"); got != "carol@example.test" {
		t.Fatalf("To = %q", got)
	}
	if message.Header.Get("Cc") != "" {
		t.Fatalf("Cc = %q", message.Header.Get("Cc"))
	}
	if subject, _ := model.HeaderWordDecoder.DecodeHeader(message.Header.Get("Subject")); subject != "Re: Møde i morgen" {
		t.Fatalf("Subject = %q", subject)
	}
	if message.Header.Get("In-Reply-To") != "<original@example.test>" || !strings.Contains(message.Header.Get("References"), "<original@example.test>") {
		t.Fatalf("threading In-Reply-To %q References %q", message.Header.Get("In-Reply-To"), message.Header.Get("References"))
	}
	text := sentText(t, message)
	if !strings.Contains(text, "Ja, det passer.") || !strings.Contains(text, "Kan du komme kl. 10?") {
		t.Fatalf("body = %q", text)
	}
	updated, err := space.GetItem(t.Context(), service.UserAccess("alice", "test"), original.ID)
	if err != nil || !hasFlag(updated.Flags, model.FlagAnswered) {
		t.Fatalf("original not marked answered: %v %v", updated.Flags, err)
	}
}

func TestReplyAllToItemDropsOwnAddressAndAddsRecipients(t *testing.T) {
	handler, space, submitted := composeHandler(t)
	original := seedOriginal(t, space)
	message := sendOne(t, handler, submitted, `<t:ReplyAllToItem><t:ToRecipients><t:Mailbox><t:EmailAddress>frank@example.test</t:EmailAddress></t:Mailbox></t:ToRecipients><t:ReferenceItemId Id="`+encodeID("i:", original.ID)+`"/><t:NewBodyContent BodyType="Text">Alle: ja.</t:NewBodyContent></t:ReplyAllToItem>`)
	if got := addresses(t, message.Header, "To"); got != "carol@example.test,erin@example.test,frank@example.test" {
		t.Fatalf("To = %q", got)
	}
	if got := addresses(t, message.Header, "Cc"); got != "dave@example.test" {
		t.Fatalf("Cc = %q", got)
	}
}

func TestForwardItemNeedsItsOwnRecipients(t *testing.T) {
	handler, space, submitted := composeHandler(t)
	original := seedOriginal(t, space)
	message := sendOne(t, handler, submitted, `<t:ForwardItem><t:ToRecipients><t:Mailbox><t:EmailAddress>frank@example.test</t:EmailAddress></t:Mailbox></t:ToRecipients><t:ReferenceItemId Id="`+encodeID("i:", original.ID)+`"/><t:NewBodyContent BodyType="Text">FYI</t:NewBodyContent></t:ForwardItem>`)
	if got := addresses(t, message.Header, "To"); got != "frank@example.test" {
		t.Fatalf("To = %q", got)
	}
	if subject, _ := model.HeaderWordDecoder.DecodeHeader(message.Header.Get("Subject")); subject != "Fw: Møde i morgen" {
		t.Fatalf("Subject = %q", subject)
	}
	if message.Header.Get("In-Reply-To") != "" {
		t.Fatalf("a forward is not a reply: In-Reply-To %q", message.Header.Get("In-Reply-To"))
	}
	if text := sentText(t, message); !strings.Contains(text, "FYI") || !strings.Contains(text, "Kan du komme kl. 10?") {
		t.Fatalf("body = %q", text)
	}
}

// A draft may be saved before it has recipients.
func TestCreateItemSavesDraftWithoutRecipients(t *testing.T) {
	handler, space, submitted := composeHandler(t)
	response := ewsRequest(t, handler, `<m:CreateItem MessageDisposition="SaveOnly"><m:SavedItemFolderId><t:DistinguishedFolderId Id="drafts"/></m:SavedItemFolderId><m:Items><t:Message><t:Subject>Later</t:Subject><t:Body BodyType="Text">draft</t:Body></t:Message></m:Items></m:CreateItem>`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `ResponseClass="Success"`) || len(*submitted) != 0 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	drafts, _ := space.GetFolderByPath(t.Context(), service.UserAccess("alice", "test"), "Drafts")
	items, _ := space.ListItems(t.Context(), service.UserAccess("alice", "test"), drafts.ID, service.ItemQuery{})
	if len(items) != 1 || !strings.Contains(string(items[0].Data), "From: \"Alice Example\" <alice@example.test>") {
		t.Fatalf("drafts = %d", len(items))
	}
}

// A draft saved without a sender gets one when it is sent.
func TestSendItemStampsSenderOnDraft(t *testing.T) {
	handler, space, submitted := composeHandler(t)
	access := service.UserAccess("alice", "test")
	drafts, _ := space.GetFolderByPath(t.Context(), access, "Drafts")
	draft, err := space.CreateItem(t.Context(), access, drafts.ID, service.ItemInput{Data: []byte("To: bob@example.test\r\nSubject: Draft\r\n\r\nbody\r\n")})
	if err != nil {
		t.Fatal(err)
	}
	response := ewsRequest(t, handler, `<m:SendItem SaveItemToFolder="true"><m:ItemIds><t:ItemId Id="`+encodeID("i:", draft.ID)+`"/></m:ItemIds></m:SendItem>`)
	if response.Code != http.StatusOK || len(*submitted) != 1 || !strings.Contains(string((*submitted)[0]), "From: \"Alice Example\" <alice@example.test>\r\n") {
		t.Fatalf("status=%d submitted=%q body=%s", response.Code, *submitted, response.Body.String())
	}
}
