package service

import (
	"strings"
	"testing"
)

func TestReaderKeepsSafeStylesheetRules(t *testing.T) {
	input := `<html><head><style type="text/css">/* reset */ body { margin: 0; padding: 0; -webkit-text-size-adjust: 100%; }
		html body .x { color: #333 }
		@import url(https://fonts.example.net/css);
		@font-face { font-family: Brand; src: url(https://fonts.example.net/brand.woff2) }
		.hero { background: url(https://tracker.example.net/bg.png); color: #fff; padding: 20px 10% }
		a[href^="https://shop.example.net/sale"] { color: red } .q { font-family: "Brace{d}" } .after { color: #111 }
		:host { display: none } ::slotted(p) { color: red } .esc\61pe { color: red }
		@supports (display: grid) { .grid { display: grid } }
		@media (prefers-color-scheme: dark) { .dark { background-color: #000 } }
		.sr-only { width: 1px; height: 1px; overflow: hidden; position: absolute; clip: rect(0, 0, 0, 0) } .pre { opacity: 0; visibility: hidden; overflow: overlay }
		@media only screen and (min-width:480px) { .mj-column-per-100 { width: 100% !important; max-width: 100%; } }
		</style><style media="screen and (max-width:600px)"><!-- .stack { display: block !important; float: none } --></style></head>` +
		`<body class="page"><div class="mj-column-per-100 hero" id="top">Hi</div><img class="logo" src="cid:logo@x"></body></html>`
	output, removed, _ := sanitizeEmailHTML(input)
	if removed {
		t.Fatalf("stylesheet resources raised the unsafe-content notice: %s", output)
	}
	for _, want := range []string{
		`<style>.rich-message-canvas{margin: 0;padding: 0}.rich-message-canvas .x{color: #333}.hero{color: #fff;padding: 20px 10%}a[href^="https://shop.example.net/sale"]{color: red}.after{color: #111}.sr-only{width: 1px;height: 1px;overflow: hidden}.pre{opacity: 0;visibility: hidden}@media only screen and (min-width:480px){.mj-column-per-100{width: 100% !important;max-width: 100%}}</style>`,
		`<style>@media screen and (max-width:600px){.stack{display: block !important;float: none}}</style>`,
		`<div class="mj-column-per-100 hero" id="top">Hi</div>`,
		`<img src="cid:logo@x" class="logo"/>`,
	} {
		if !strings.Contains(output, want) {
			t.Errorf("sanitized HTML lacks %s:\n%s", want, output)
		}
	}
	for _, unwanted := range []string{"url(", "@import", "font-face", "Brand", ":host", "slotted", "esc", "grid", "text-size-adjust", "<!--", "reset", "Brace", ".dark"} {
		if strings.Contains(output, unwanted) {
			t.Errorf("sanitized HTML kept %q:\n%s", unwanted, output)
		}
	}
}

func TestReaderStylesheetCannotEscape(t *testing.T) {
	for _, input := range []string{
		`<style>p { color: red }</style><script>alert(1)</script>`,
		`<style>p { color: expression(alert(1)) }</style>`,
		`<style>p { behavior: url(x.htc) }</style>`,
		`<style>@media screen { p { -moz-binding: url(x.xml#y) } }</style>`,
	} {
		output, removed, _ := sanitizeEmailHTML(input)
		if !removed {
			t.Errorf("%s: script was not flagged: %s", input, output)
		}
		for _, unwanted := range []string{"<script", "expression", "behavior", "binding"} {
			if strings.Contains(output, unwanted) {
				t.Errorf("%s: kept %q: %s", input, unwanted, output)
			}
		}
	}
	for _, input := range []string{
		`<style>p { color: red; } } div { color: blue</style>`,
		`<style>p { color: "</style>" }</style>`,
		`<style media="screen and (url(x))">p { color: red }</style>`,
		`<style>@media screen { @media print { @media all { @media all { p { color: red } } } } }</style>`,
	} {
		output, _, _ := sanitizeEmailHTML(input)
		if strings.Contains(output, "</style>") && strings.Count(output, "<style>") != strings.Count(output, "</style>") || strings.Contains(output, "url(") {
			t.Errorf("%s: unbalanced or unsafe output: %s", input, output)
		}
	}
	if output, _, _ := sanitizeEmailHTML(`<style>` + strings.Repeat(".a{color:red}", 20000) + `</style><p>x</p>`); strings.Contains(output, "<style>") || !strings.Contains(output, "<p>x</p>") {
		t.Errorf("an oversized stylesheet was kept or took the body with it: %.200s", output)
	}
}

func TestComposerDropsStylesheetsAndSelectors(t *testing.T) {
	output := SanitizeComposeHTML(`<style>p { color: red }</style><p class="x" id="y" style="color: blue">Hi</p>`)
	if output != `<p style="color: blue">Hi</p>` {
		t.Fatalf("outgoing HTML = %s", output)
	}
}
