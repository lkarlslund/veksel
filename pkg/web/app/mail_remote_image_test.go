package app

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lkarlslund/veksel/pkg/model"
	"github.com/lkarlslund/veksel/pkg/netguard"
)

func TestRemoteImageProxy(t *testing.T) {
	picture := image.NewRGBA(image.Rect(0, 0, 2, 2))
	picture.Set(0, 0, color.RGBA{R: 255, A: 255})
	var logo bytes.Buffer
	if err := png.Encode(&logo, picture); err != nil {
		t.Fatal(err)
	}
	var userAgents, referers []string
	images := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgents, referers = append(userAgents, r.UserAgent()), append(referers, r.Referer())
		switch r.URL.Path {
		case "/logo.png":
			w.Header().Set("Content-Type", "text/plain") // the bytes decide, not the label
			_, _ = w.Write(logo.Bytes())
		case "/moved.png":
			http.Redirect(w, r, "/logo.png", http.StatusFound)
		case "/page.png":
			_, _ = io.WriteString(w, "<html><script>alert(1)</script></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(images.Close)

	_, ts, serverURL, client, _ := richMailFixtureWith(t, func(handler *Handler) {
		handler.remoteImageDialer = &netguard.Dialer{AllowPrivate: func() bool { return true }}
	})
	raw := "From: News <news@example.net>\r\nTo: alice@example.test\r\nSubject: Offers\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		`<p>Hi</p><img src="` + images.URL + `/logo.png"><img src="` + images.URL + `/moved.png"><img src="` + images.URL + `/page.png"><img src="` + images.URL + `/gone.png">`
	itemID, err := ts.ItemStore().Append(t.Context(), model.InboxFolderID("alice"), []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	proxy := func(client *http.Client, source string) (*http.Response, []byte) {
		t.Helper()
		response, err := client.Get(serverURL + "/api/v1/workspace/mail/messages/" + url.PathEscape(itemID) + "/remote-image?url=" + url.QueryEscape(source))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response, body
	}

	for _, path := range []string{"/logo.png", "/moved.png"} {
		response, body := proxy(client, images.URL+path)
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "image/png" || !bytes.Equal(body, logo.Bytes()) {
			t.Fatalf("%s: status=%d type=%q bytes=%d", path, response.StatusCode, response.Header.Get("Content-Type"), len(body))
		}
		if response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Content-Security-Policy") != "sandbox; default-src 'none'" {
			t.Fatalf("%s: proxied image headers = %v", path, response.Header)
		}
	}
	for _, agent := range userAgents {
		if agent != "Mozilla/5.0 (compatible; Veksel image proxy)" {
			t.Fatalf("the image server saw user agent %q", agent)
		}
	}
	for _, referer := range referers {
		if referer != "" {
			t.Fatalf("the image server saw referer %q", referer)
		}
	}
	if response, _ := proxy(client, images.URL+"/page.png"); response.StatusCode != http.StatusBadGateway {
		t.Fatalf("an HTML page was passed on as an image: status=%d", response.StatusCode)
	}
	if response, _ := proxy(client, images.URL+"/gone.png"); response.StatusCode != http.StatusBadGateway {
		t.Fatalf("a missing image status=%d", response.StatusCode)
	}
	fetches := len(userAgents)
	for _, source := range []string{images.URL + "/other.png", "https://elsewhere.example.net/logo.png", "file:///etc/passwd", ""} {
		if response, _ := proxy(client, source); response.StatusCode != http.StatusNotFound && response.StatusCode != http.StatusBadRequest {
			t.Fatalf("%q: status=%d, want the proxy to refuse an image the message does not hold", source, response.StatusCode)
		}
	}
	if len(userAgents) != fetches {
		t.Fatal("the proxy fetched an image the message does not hold")
	}

	bobClient := testClient(t)
	loginExistingUser(t, bobClient, serverURL, "bob")
	if response, _ := proxy(bobClient, images.URL+"/logo.png"); response.StatusCode == http.StatusOK || len(userAgents) != fetches {
		t.Fatalf("bob proxied an image of alice's message: status=%d", response.StatusCode)
	}
}

// The proxy's default dialer refuses private and loopback addresses, so a
// message cannot make the server fetch from the internal network.
func TestRemoteImageProxyRefusesPrivateAddresses(t *testing.T) {
	fetched := false
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fetched = true }))
	t.Cleanup(internal.Close)
	_, ts, serverURL, client, _ := richMailFixture(t)
	source := internal.URL + "/admin.png"
	raw := "From: news@example.net\r\nTo: alice@example.test\r\nSubject: Probe\r\nContent-Type: text/html\r\n\r\n<img src=\"" + source + "\">"
	itemID, err := ts.ItemStore().Append(t.Context(), model.InboxFolderID("alice"), []byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get(serverURL + "/api/v1/workspace/mail/messages/" + url.PathEscape(itemID) + "/remote-image?url=" + url.QueryEscape(source))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadGateway || fetched {
		t.Fatalf("loopback image status=%d fetched=%v", response.StatusCode, fetched)
	}
}
