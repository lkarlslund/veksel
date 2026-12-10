package ews

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A source with a mailbox reads that mailbox through Exchange impersonation:
// every request carries the ExchangeImpersonation header and anchors on the
// mailbox, while authenticating as the service account.
func TestSourceImpersonatesMailbox(t *testing.T) {
	var bodies []string
	var anchors []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(data))
		anchors = append(anchors, r.Header.Get("X-AnchorMailbox"))
		if user, _, _ := r.BasicAuth(); user != "svc-import" {
			t.Errorf("authenticated as %q", user)
		}
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		_, _ = io.WriteString(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:FindFolderResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><m:ResponseMessages><m:FindFolderResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode></m:FindFolderResponseMessage></m:ResponseMessages></m:FindFolderResponse></s:Body></s:Envelope>`)
	}))
	defer server.Close()
	source, err := New(Config{Endpoint: server.URL, Username: "svc-import", Password: "secret", Mailbox: "bob@example.test", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if got := source.ID(); !strings.HasPrefix(got, "ews://bob@example.test@") {
		t.Fatalf("ID = %q, want the mailbox", got)
	}
	if _, err := source.callRaw(t.Context(), `<m:FindFolder/>`); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 1 || !strings.Contains(bodies[0], `<t:ExchangeImpersonation><t:ConnectingSID><t:PrimarySmtpAddress>bob@example.test</t:PrimarySmtpAddress>`) {
		t.Fatalf("request lacks impersonation header: %v", bodies)
	}
	if anchors[0] != "bob@example.test" {
		t.Fatalf("X-AnchorMailbox = %q", anchors[0])
	}

	own, err := New(Config{Endpoint: server.URL, Username: "svc-import", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := own.callRaw(t.Context(), `<m:FindFolder/>`); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bodies[1], "ExchangeImpersonation") || anchors[1] != "svc-import" {
		t.Fatalf("own-mailbox request impersonates: %s (anchor %q)", bodies[1], anchors[1])
	}

	for _, bad := range []string{"bob", "bob@example.test<x>", "a b@example.test"} {
		if _, err := New(Config{Endpoint: server.URL, Username: "svc-import", Mailbox: bad}); err == nil {
			t.Errorf("mailbox %q accepted", bad)
		}
	}
}
