package app

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lkarlslund/veksel/pkg/netguard"
	"github.com/lkarlslund/veksel/pkg/service"
)

const (
	// remoteImageLimit bounds one proxied image.
	remoteImageLimit = 10 << 20
	// remoteImageTimeout bounds fetching one proxied image, redirects
	// included.
	remoteImageTimeout = 20 * time.Second
	// remoteImageRedirects bounds the redirects one image may follow.
	remoteImageRedirects = 5
)

// remoteImageTypes are the image formats the proxy passes on, keyed by the
// type http.DetectContentType reports. SVG is left out, since it can carry
// script when opened on its own.
var remoteImageTypes = map[string]bool{
	"image/bmp": true, "image/gif": true, "image/jpeg": true, "image/png": true, "image/webp": true,
	"image/x-icon": true, "image/vnd.microsoft.icon": true,
}

// remoteImageClient fetches proxied images through netguard, so a message
// cannot point the server at a private or loopback address, also not by a
// redirect or a DNS answer that changes.
func (h *Handler) remoteImageClient() *http.Client {
	h.remoteImageOnce.Do(func() {
		dialer := h.remoteImageDialer
		if dialer == nil {
			dialer = &netguard.Dialer{}
		}
		transport := dialer.Transport()
		transport.MaxResponseHeaderBytes = 64 << 10
		h.remoteImageHTTP = &http.Client{
			Transport: transport,
			Timeout:   remoteImageTimeout,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				if len(via) >= remoteImageRedirects {
					return errors.New("too many redirects")
				}
				if request.URL.Scheme != "http" && request.URL.Scheme != "https" {
					return errors.New("redirect leaves HTTP")
				}
				// The client names the redirecting address; the image
				// server learns nothing of where the image was shown.
				request.Header.Del("Referer")
				return nil
			},
		}
	})
	return h.remoteImageHTTP
}

// apiWorkspaceMailRemoteImage shows one remote image of a message the
// viewer can read. The browser loads only same-origin images, so the reader
// asks for remote images here when the user shows them: the sender's server
// sees this server rather than the user's address and browser, an http:
// image still loads on the https: page, and only an image the message
// itself holds is fetched.
func (h *Handler) apiWorkspaceMailRemoteImage(w http.ResponseWriter, r *http.Request) {
	source := r.URL.Query().Get("url")
	parsed, err := url.Parse(source)
	if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		jsonError(w, http.StatusBadRequest, "url must be an http or https address")
		return
	}
	projection, err := h.mimeReader.Project(r.Context(), webAccess(currentActor(r), currentSubject(r), currentActingMode(r)), r.PathValue("id"))
	if err != nil {
		apiError(w, err)
		return
	}
	if !service.ReferencesRemoteImage(projection.HTML, source) {
		jsonError(w, http.StatusNotFound, "the message has no such image")
		return
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, source, nil)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "url must be an http or https address")
		return
	}
	// AVIF is not asked for: http.DetectContentType cannot confirm it.
	request.Header.Set("Accept", "image/webp,image/png,image/jpeg,image/gif,image/*;q=0.8")
	request.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Veksel image proxy)")
	response, err := h.remoteImageClient().Do(request)
	if err != nil {
		jsonError(w, http.StatusBadGateway, remoteImageFailure(err))
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		jsonError(w, http.StatusBadGateway, fmt.Sprintf("the image server answered HTTP %d", response.StatusCode))
		return
	}
	if response.ContentLength > remoteImageLimit {
		jsonError(w, http.StatusBadGateway, "the image is too large")
		return
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, remoteImageLimit+1))
	if err != nil {
		jsonError(w, http.StatusBadGateway, "the image could not be read")
		return
	}
	if len(data) > remoteImageLimit {
		jsonError(w, http.StatusBadGateway, "the image is too large")
		return
	}
	contentType := http.DetectContentType(data)
	if !remoteImageTypes[contentType] {
		jsonError(w, http.StatusBadGateway, "the address does not hold a supported image")
		return
	}
	header := w.Header()
	header.Set("Cache-Control", "private, max-age=86400")
	header.Set("Content-Length", strconv.Itoa(len(data)))
	header.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	header.Set("Content-Type", contentType)
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	_, _ = io.Copy(w, bytes.NewReader(data))
}

func remoteImageFailure(err error) string {
	if errors.Is(err, netguard.ErrForbiddenAddress) {
		return "the image address is on a private network"
	}
	return "the image could not be fetched"
}
