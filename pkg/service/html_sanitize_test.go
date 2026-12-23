package service

import (
	"strings"
	"testing"
)

func TestSanitizeEmailHTMLKeepsNewsletterLayout(t *testing.T) {
	input := `<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8">` +
		`<link href="https://fonts.example.net/css?family=Sans" rel="stylesheet"><style>p{margin:0}</style></head><body>` +
		`<center><table align="center" bgcolor="#fcf8f2" border="0" cellpadding="0" cellspacing="0" width="600">` +
		`<tr><td align="center" valign="top" width="50%" style="background:#ffffff;display:block;word-break:break-word;font-size:20px !important;padding:30px 12%` + "\n\t  " + `30px 12%">Hello</td>` +
		`<td bgcolor="javascript:alert(1)" valign="sideways" width="100vw" style="display:flex">Hi</td></tr></table></center>` +
		`<img data-x="1" src="https://images.example.net/logo.png" style="display:block;max-height:120px;margin:0px auto"></body></html>`
	output, removed, remote := sanitizeEmailHTML(input)
	if removed {
		t.Fatalf("charset meta, a font link, and layout markup raised the unsafe-content notice: %s", output)
	}
	if !remote {
		t.Fatal("the remote logo was not reported as blocked")
	}
	for _, want := range []string{
		`<style>p{margin: 0}</style>`,
		`<center>`,
		`<table align="center" bgcolor="#fcf8f2" border="0" cellpadding="0" cellspacing="0" width="600">`,
		`<td align="center" valign="top" width="50%" style="background: #ffffff; display: block; word-break: break-word; font-size: 20px; padding: 30px 12% 30px 12%">`,
		`style="display: block; max-height: 120px; margin: 0px auto"`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("sanitized HTML lacks %s:\n%s", want, output)
		}
	}
	for _, unwanted := range []string{"javascript", "sideways", "100vw", "flex", "fonts.example.net", "data-x"} {
		if strings.Contains(output, unwanted) {
			t.Errorf("sanitized HTML kept %q:\n%s", unwanted, output)
		}
	}
}

func TestSanitizeEmailHTMLFlagsActiveContent(t *testing.T) {
	for _, input := range []string{
		`<meta http-equiv="refresh" content="0;url=https://example.net/"><p>x</p>`,
		`<div style="width: expression(alert(1))">x</div>`,
		`<form action="https://example.net/"><input name="q"></form>`,
	} {
		output, removed, _ := sanitizeEmailHTML(input)
		if !removed {
			t.Errorf("%s: active content was not flagged", input)
		}
		if strings.Contains(output, "url(") || strings.Contains(output, "<form") {
			t.Errorf("%s: kept active content: %s", input, output)
		}
	}
}

// A background image is dropped like any remote resource the reader cannot
// show, without the unsafe-content notice.
func TestSanitizeEmailHTMLDropsBackgroundImagesQuietly(t *testing.T) {
	for _, input := range []string{
		`<table><tr><td style="background:url(https://tracker.example.net/p.gif);color:#111">x</td></tr></table>`,
		`<div style="background: #fff url('https://tracker.example.net/p.gif')">x</div>`,
		`<div style="background-image: image-set('https://tracker.example.net/p.gif' 1x)">x</div>`,
	} {
		output, removed, _ := sanitizeEmailHTML(input)
		if removed || strings.Contains(output, "tracker") {
			t.Errorf("%s: removed=%v output=%s", input, removed, output)
		}
	}
}

func TestReferencesRemoteImage(t *testing.T) {
	sanitized, _, _ := sanitizeEmailHTML(`<p>Hi</p><img src="https://cdn.example.net/a.png?x=1&amp;y=2"><img src="//cdn.example.net/b.png">`)
	for source, want := range map[string]bool{
		"https://cdn.example.net/a.png?x=1&y=2": true,
		"https://cdn.example.net/b.png":         true,
		"https://cdn.example.net/a.png":         false,
		"https://cdn.example.net/c.png":         false,
		"":                                      false,
	} {
		if got := ReferencesRemoteImage(sanitized, source); got != want {
			t.Errorf("ReferencesRemoteImage(%q) = %v, want %v", source, got, want)
		}
	}
}
