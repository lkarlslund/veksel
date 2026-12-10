package ews

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const busyFault = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode xmlns:a="http://schemas.microsoft.com/exchange/services/2006/types">a:ErrorServerBusy</faultcode><faultstring xml:lang="en-US">The server cannot service this request right now. Try again later.</faultstring><detail><e:ResponseCode xmlns:e="http://schemas.microsoft.com/exchange/services/2006/errors">ErrorServerBusy</e:ResponseCode><e:Message xmlns:e="http://schemas.microsoft.com/exchange/services/2006/errors">The server cannot service this request right now. Try again later.</e:Message><t:MessageXml xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><t:Value Name="BackOffMilliseconds">10</t:Value></t:MessageXml></detail></s:Fault></s:Body></s:Envelope>`

const ok = `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:FindFolderResponse xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><m:ResponseMessages><m:FindFolderResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode></m:FindFolderResponseMessage></m:ResponseMessages></m:FindFolderResponse></s:Body></s:Envelope>`

// Exchange answers ErrorServerBusy with HTTP 500 and a SOAP fault; the
// request is retried after the back-off instead of failing the folder.
func TestSourceRetriesServerBusyFault(t *testing.T) {
	saved := faultRetries
	faultRetries = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { faultRetries = saved })
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		if calls == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, busyFault)
			return
		}
		_, _ = fmt.Fprint(w, ok)
	}))
	defer server.Close()
	source, err := New(Config{Endpoint: server.URL, Username: "svc", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.callRaw(t.Context(), `<m:FindFolder/>`); err != nil {
		t.Fatalf("busy fault was not retried: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

// A fault that is not transient names its response code.
func TestSourceReportsFaultCodeFromHTTP500(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprint(w, strings.ReplaceAll(busyFault, "ErrorServerBusy", "ErrorItemCorrupt"))
	}))
	defer server.Close()
	source, err := New(Config{Endpoint: server.URL, Username: "svc", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = source.callRaw(t.Context(), `<m:GetItem/>`)
	if err == nil || !strings.Contains(err.Error(), "ErrorItemCorrupt") {
		t.Fatalf("err = %v, want the fault code", err)
	}
}
