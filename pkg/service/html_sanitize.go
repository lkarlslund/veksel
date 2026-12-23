package service

import (
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// htmlPolicy selects the rules for one sanitizer pass. The reader keeps
// remote images inert behind data-remote-src; outgoing composer HTML keeps
// cid: and http(s) image sources and never adds reader-only attributes.
type htmlPolicy struct {
	outgoing bool
}

// htmlSanitizer drops everything outside the allowlist; removed reports only
// active content (scripts, frames, forms, event handlers, script URLs and
// script-running CSS) so the reader's "unsafe content" notice is not raised
// for the presentational markup and background images every newsletter
// carries.
type htmlSanitizer struct {
	policy  htmlPolicy
	removed bool
	remote  bool
	// styleBytes counts the stylesheet text kept so far.
	styleBytes int
}

// safeEmailElements are kept with their (filtered) attributes; any other
// element is unwrapped and only its children survive.
var safeEmailElements = map[string]bool{
	"a": true, "b": true, "blockquote": true, "br": true, "caption": true, "center": true, "code": true, "col": true,
	"colgroup": true, "del": true, "div": true,
	"em": true, "h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true, "hr": true,
	"i": true, "img": true, "ins": true, "li": true, "ol": true, "p": true, "pre": true, "s": true, "small": true,
	"span": true, "strike": true, "strong": true, "sub": true, "sup": true, "table": true, "tbody": true,
	"td": true, "tfoot": true, "th": true, "thead": true, "tr": true, "u": true, "ul": true,
}

// droppedEmailElements are removed together with their content.
var droppedEmailElements = map[string]bool{
	"applet": true, "audio": true, "base": true, "button": true, "canvas": true, "embed": true, "form": true,
	"frame": true, "frameset": true, "head": true, "iframe": true, "input": true, "link": true, "math": true,
	"meta": true, "noscript": true, "object": true, "option": true, "script": true, "select": true, "style": true,
	"svg": true, "template": true, "textarea": true, "title": true, "video": true,
}

// activeEmailElements are the dropped elements that execute, embed, or
// submit content. Dropping head, title, style, a stylesheet or font link, or
// a meta tag that only names the charset is not worth a notice: nearly every
// newsletter carries them.
var activeEmailElements = map[string]bool{
	"applet": true, "audio": true, "base": true, "button": true, "canvas": true, "embed": true, "form": true,
	"frame": true, "frameset": true, "iframe": true, "input": true, "math": true, "object": true,
	"script": true, "select": true, "svg": true, "template": true, "textarea": true, "video": true,
}

// activeMetaHeaders are the http-equiv values that act on the page.
var activeMetaHeaders = map[string]bool{"refresh": true, "set-cookie": true, "content-security-policy": true}

// layoutAttributes are the presentational table attributes newsletters lay
// out with; each value is checked against its pattern and none can load a
// resource.
var layoutAttributes = map[string]map[string]*regexp.Regexp{
	"table":    {"align": alignValue, "bgcolor": colorValue, "border": cssDigits, "cellpadding": cssDigits, "cellspacing": cssDigits, "height": lengthValue, "width": lengthValue},
	"tr":       {"align": alignValue, "bgcolor": colorValue, "valign": valignValue},
	"td":       {"align": alignValue, "bgcolor": colorValue, "height": lengthValue, "valign": valignValue, "width": lengthValue},
	"th":       {"align": alignValue, "bgcolor": colorValue, "height": lengthValue, "valign": valignValue, "width": lengthValue},
	"col":      {"align": alignValue, "span": cssDigits, "valign": valignValue, "width": lengthValue},
	"colgroup": {"align": alignValue, "span": cssDigits, "valign": valignValue, "width": lengthValue},
	"tbody":    {"align": alignValue, "valign": valignValue},
	"thead":    {"align": alignValue, "valign": valignValue},
	"tfoot":    {"align": alignValue, "valign": valignValue},
	"div":      {"align": alignValue},
	"p":        {"align": alignValue},
	"h1":       {"align": alignValue}, "h2": {"align": alignValue}, "h3": {"align": alignValue},
	"h4": {"align": alignValue}, "h5": {"align": alignValue}, "h6": {"align": alignValue},
}

// safeCSSProperties are presentational declarations allowed in style
// attributes. Positioning and anything that can load a resource are
// excluded so message content cannot overlay the application; overflow and
// visibility only clip or hide the message's own content. The
// background shorthand passes only without an image, since sanitizeCSS
// refuses every function but the color ones.
var safeCSSProperties = map[string]bool{
	"background": true, "background-color": true, "border": true, "border-bottom": true, "border-bottom-color": true,
	"border-bottom-left-radius": true, "border-bottom-right-radius": true, "border-bottom-style": true,
	"border-bottom-width": true, "border-collapse": true, "border-color": true, "border-left": true,
	"border-left-color": true, "border-left-style": true, "border-left-width": true, "border-radius": true,
	"border-right": true, "border-right-color": true, "border-right-style": true, "border-right-width": true,
	"border-spacing": true, "border-style": true, "border-top": true, "border-top-color": true,
	"border-top-left-radius": true, "border-top-right-radius": true, "border-top-style": true,
	"border-top-width": true, "border-width": true, "clear": true, "color": true, "direction": true, "display": true, "float": true, "font": true,
	"font-family": true, "font-size": true, "font-style": true, "font-variant": true, "font-weight": true,
	"height": true, "letter-spacing": true, "line-height": true, "list-style-type": true, "margin": true,
	"margin-bottom": true, "margin-left": true, "margin-right": true, "margin-top": true, "max-height": true,
	"max-width": true, "min-height": true, "min-width": true, "opacity": true, "overflow": true, "overflow-wrap": true,
	"overflow-x": true, "overflow-y": true, "padding": true,
	"padding-bottom": true, "padding-left": true, "padding-right": true, "padding-top": true, "table-layout": true,
	"text-align": true, "text-decoration": true, "text-decoration-color": true, "text-decoration-line": true,
	"text-indent": true, "text-transform": true, "vertical-align": true, "visibility": true, "white-space": true, "width": true,
	"word-break": true, "word-spacing": true, "word-wrap": true,
}

// cssKeywordValues limit the properties that take only keywords. Float and
// clear stay inside the reader's canvas, which contains its floats.
var cssKeywordValues = map[string]map[string]bool{
	"display":    safeDisplayValues,
	"float":      {"left": true, "right": true, "none": true},
	"clear":      {"left": true, "right": true, "both": true, "none": true},
	"overflow":   overflowValues,
	"overflow-x": overflowValues,
	"overflow-y": overflowValues,
	"visibility": {"visible": true, "hidden": true, "collapse": true},
}

var overflowValues = map[string]bool{"visible": true, "hidden": true, "clip": true, "auto": true, "scroll": true}

// safeDisplayValues are the display values a message may use: the block,
// inline, and table flow newsletters lay out with, and none for the hidden
// preview line. Flex, grid, and contents stay out of the reader.
var safeDisplayValues = map[string]bool{
	"block": true, "inline": true, "inline-block": true, "inline-table": true, "list-item": true, "none": true,
	"table": true, "table-cell": true, "table-row": true, "table-row-group": true,
}

var (
	safeCSSValue     = regexp.MustCompile(`^[a-zA-Z0-9 #.,%()'"+/\-]*$`)
	negativeCSSValue = regexp.MustCompile(`(^|[\s(,])-(\d|\.\d)`)
	cssDigits        = regexp.MustCompile(`^\d{1,4}$`)
	dataImageSource  = regexp.MustCompile(`^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\s]+$`)
	cssImportant     = regexp.MustCompile(`(?i)\s*!\s*important\s*$`)
	alignValue       = regexp.MustCompile(`^(?i:left|center|right|justify)$`)
	valignValue      = regexp.MustCompile(`^(?i:top|middle|bottom|baseline)$`)
	colorValue       = regexp.MustCompile(`^(#[0-9a-fA-F]{3,8}|[a-zA-Z]{3,20})$`)
	lengthValue      = regexp.MustCompile(`^\d{1,4}(\.\d{1,2})?(%|px)?$`)
	classValue       = regexp.MustCompile(`^\s*[A-Za-z0-9_\-]+(\s+[A-Za-z0-9_\-]+)*\s*$`)
	idValue          = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_\-:.]{0,99}$`)
)

// sanitizeEmailHTML prepares received HTML for the reader. It reports whether
// unsafe content was removed and whether remote images were blocked.
func sanitizeEmailHTML(input string) (string, bool, bool) {
	sanitizer := &htmlSanitizer{}
	output := sanitizer.run(input)
	return output, sanitizer.removed, sanitizer.remote
}

// SanitizeComposeHTML applies the outgoing allowlist to HTML submitted by the
// web composer or stored as a signature: no scripts, forms, event handlers,
// remote frames, or resource-loading CSS survive.
func SanitizeComposeHTML(input string) string {
	sanitizer := &htmlSanitizer{policy: htmlPolicy{outgoing: true}}
	return strings.TrimSpace(sanitizer.run(input))
}

func (s *htmlSanitizer) run(input string) string {
	contextNode := &html.Node{Type: html.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := html.ParseFragment(strings.NewReader(input), contextNode)
	if err != nil {
		s.removed = true
		return html.EscapeString(input)
	}
	var output strings.Builder
	for _, node := range nodes {
		for _, safe := range s.node(node) {
			_ = html.Render(&output, safe)
		}
	}
	return output.String()
}

func (s *htmlSanitizer) node(node *html.Node) []*html.Node {
	switch node.Type {
	case html.TextNode:
		return []*html.Node{{Type: html.TextNode, Data: node.Data}}
	case html.ElementNode:
	default:
		return nil
	}
	name := strings.ToLower(node.Data)
	if name == "style" && !s.policy.outgoing {
		return s.stylesheet(node)
	}
	if droppedEmailElements[name] {
		s.removed = s.removed || activeEmailElements[name] || name == "meta" && activeMetaHeaders[strings.ToLower(strings.TrimSpace(attributeValue(node, "http-equiv")))]
		return nil
	}
	children := make([]*html.Node, 0)
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		children = append(children, s.node(child)...)
	}
	if name == "font" {
		return s.font(node, children)
	}
	if !safeEmailElements[name] {
		s.flagActiveAttributes(node)
		return children
	}
	clean := &html.Node{Type: html.ElementNode, Data: name}
	if name == "img" {
		if !s.image(node, clean) {
			return nil
		}
		return []*html.Node{clean}
	}
	for _, attribute := range node.Attr {
		key, value := strings.ToLower(attribute.Key), attribute.Val
		switch {
		case name == "a" && key == "href" && safeEmailLink(value):
			clean.Attr = append(clean.Attr, html.Attribute{Key: "href", Val: strings.TrimSpace(value)})
		case key == "title":
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: value})
		case s.keepsSelectorAttribute(key, value):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: strings.Join(strings.Fields(value), " ")})
		case (name == "td" || name == "th") && (key == "colspan" || key == "rowspan") && cssDigits.MatchString(value):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: value})
		case name == "ol" && key == "start" && cssDigits.MatchString(value):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: value})
		case name == "blockquote" && key == "type" && strings.EqualFold(value, "cite"):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: "cite"})
		case key == "dir" && (value == "ltr" || value == "rtl" || value == "auto"):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: value})
		case key == "style":
			s.style(clean, value)
		case layoutAttributes[name][key] != nil && layoutAttributes[name][key].MatchString(strings.TrimSpace(value)):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: strings.TrimSpace(value)})
		default:
			s.flagActiveAttribute(key, value)
		}
	}
	if name == "a" && !s.policy.outgoing {
		clean.Attr = append(clean.Attr, html.Attribute{Key: "rel", Val: "nofollow noopener noreferrer"})
	}
	for _, child := range children {
		clean.AppendChild(child)
	}
	return []*html.Node{clean}
}

// image keeps cid: references in both policies. Remote sources stay inert
// in the reader (data-remote-src) until the user shows them, and are kept as
// written in outgoing mail. Inline data: images are kept only by the reader;
// the composer turns them into Content-ID parts before submission.
func (s *htmlSanitizer) image(node, clean *html.Node) bool {
	source := ""
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, "src") {
			source = strings.TrimSpace(attribute.Val)
		}
	}
	lower := strings.ToLower(source)
	if strings.HasPrefix(lower, "//") {
		source, lower = "https:"+source, "https:"+lower
	}
	switch {
	case strings.HasPrefix(lower, "cid:") && len(source) > 4:
		clean.Attr = append(clean.Attr, html.Attribute{Key: "src", Val: source})
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		if _, err := url.Parse(source); err != nil {
			s.removed = true
			return false
		}
		if s.policy.outgoing {
			clean.Attr = append(clean.Attr, html.Attribute{Key: "src", Val: source})
		} else {
			s.remote = true
			clean.Attr = append(clean.Attr, html.Attribute{Key: "data-remote-src", Val: source})
		}
	case !s.policy.outgoing && dataImageSource.MatchString(source):
		clean.Attr = append(clean.Attr, html.Attribute{Key: "src", Val: source})
	default:
		s.removed = s.removed || source != ""
		return false
	}
	for _, attribute := range node.Attr {
		key, value := strings.ToLower(attribute.Key), attribute.Val
		switch {
		case key == "src":
		case key == "alt" || key == "title":
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: value})
		case s.keepsSelectorAttribute(key, value):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: strings.Join(strings.Fields(value), " ")})
		case (key == "width" || key == "height") && cssDigits.MatchString(value):
			clean.Attr = append(clean.Attr, html.Attribute{Key: key, Val: value})
		case key == "style":
			s.style(clean, value)
		default:
			s.flagActiveAttribute(key, value)
		}
	}
	return true
}

// keepsSelectorAttribute reports a class or id the message's own
// stylesheet rules select by. The reader keeps them, since its shadow root
// confines those rules to the message; outgoing mail does not need them.
func (s *htmlSanitizer) keepsSelectorAttribute(key, value string) bool {
	switch {
	case s.policy.outgoing:
		return false
	case key == "class":
		return classValue.MatchString(value)
	case key == "id":
		return idValue.MatchString(value)
	}
	return false
}

// stylesheet keeps the safe rules of a <style> element for the reader. A
// media attribute becomes an @media block around them.
func (s *htmlSanitizer) stylesheet(node *html.Node) []*html.Node {
	var text strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.TextNode {
			text.WriteString(child.Data)
		}
	}
	css, runs := sanitizeStylesheet(text.String())
	s.removed = s.removed || runs
	if media := strings.Join(strings.Fields(attributeValue(node, "media")), " "); css != "" && media != "" && !strings.EqualFold(media, "all") {
		if !safeMediaCondition(media) {
			return nil
		}
		css = "@media " + media + "{" + css + "}"
	}
	// Selectors and values never hold "<", so the text cannot end the
	// style element early; the check keeps that true if either widens.
	if css == "" || strings.Contains(css, "<") || s.styleBytes+len(css) > maxMessageStylesheet {
		return nil
	}
	s.styleBytes += len(css)
	clean := &html.Node{Type: html.ElementNode, Data: "style", DataAtom: atom.Style}
	clean.AppendChild(&html.Node{Type: html.TextNode, Data: css})
	return []*html.Node{clean}
}

func attributeValue(node *html.Node, key string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, key) {
			return attribute.Val
		}
	}
	return ""
}

// ReferencesRemoteImage reports whether reader HTML produced by the
// sanitizer holds an inert remote image with exactly this source, so the
// image proxy fetches only what the message itself shows.
func ReferencesRemoteImage(sanitized, source string) bool {
	tokenizer := html.NewTokenizer(strings.NewReader(sanitized))
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			return false
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := tokenizer.TagName()
			if string(name) != "img" {
				continue
			}
			for more {
				var key, value []byte
				key, value, more = tokenizer.TagAttr()
				if string(key) == "data-remote-src" && string(value) == source {
					return true
				}
			}
		}
	}
}

func (s *htmlSanitizer) flagActiveAttributes(node *html.Node) {
	for _, attribute := range node.Attr {
		s.flagActiveAttribute(strings.ToLower(attribute.Key), attribute.Val)
	}
}

// flagActiveAttribute records a dropped attribute that would have run script
// or loaded content; layout attributes such as class, border, or bgcolor are
// dropped silently.
func (s *htmlSanitizer) flagActiveAttribute(key, value string) {
	switch {
	case strings.HasPrefix(key, "on"), key == "srcdoc", key == "formaction", key == "action":
		s.removed = true
	case key == "href" || key == "src" || key == "background" || key == "xlink:href":
		scheme, _, found := strings.Cut(strings.ToLower(strings.TrimSpace(value)), ":")
		s.removed = s.removed || found && (scheme == "javascript" || scheme == "vbscript" || scheme == "data")
	case key == "style":
		if _, active := sanitizeCSS(value); active {
			s.removed = true
		}
	}
}

// font converts legacy <font> markup into a styled span.
func (s *htmlSanitizer) font(node *html.Node, children []*html.Node) []*html.Node {
	sizes := map[string]string{"1": "x-small", "2": "small", "3": "medium", "4": "large", "5": "x-large", "6": "xx-large", "7": "xxx-large"}
	var declarations []string
	for _, attribute := range node.Attr {
		switch strings.ToLower(attribute.Key) {
		case "color":
			declarations = append(declarations, "color: "+attribute.Val)
		case "face":
			declarations = append(declarations, "font-family: "+attribute.Val)
		case "size":
			if size := sizes[strings.TrimSpace(attribute.Val)]; size != "" {
				declarations = append(declarations, "font-size: "+size)
			}
		case "style":
			declarations = append(declarations, attribute.Val)
		}
	}
	clean := &html.Node{Type: html.ElementNode, Data: "span", DataAtom: atom.Span}
	s.style(clean, strings.Join(declarations, ";"))
	if len(clean.Attr) == 0 {
		return children
	}
	for _, child := range children {
		clean.AppendChild(child)
	}
	return []*html.Node{clean}
}

func (s *htmlSanitizer) style(clean *html.Node, value string) {
	safe, active := sanitizeCSS(value)
	if active {
		s.removed = true
	}
	if safe != "" {
		clean.Attr = append(clean.Attr, html.Attribute{Key: "style", Val: safe})
	}
}

// sanitizeCSS keeps allowlisted declarations whose values cannot load
// resources, call functions other than colors, or shift content outside its
// box. It reports whether a dropped declaration would have run script; a
// dropped background image or layout rule is not worth a notice.
// A style attribute already outranks the reader's own rules, so !important
// is dropped there.
func sanitizeCSS(value string) (string, bool) {
	var kept []string
	active := false
	for _, declaration := range strings.Split(value, ";") {
		safe, _, runs := sanitizeDeclaration(declaration)
		if safe != "" {
			kept = append(kept, safe)
		}
		active = active || runs
	}
	return strings.Join(kept, "; "), active
}

// sanitizeDeclarations keeps the safe declarations of a stylesheet rule
// with their !important flags, which stylesheet rules need to outrank the
// inline styles of the same message, and reports dropped script.
func sanitizeDeclarations(block string) (string, bool) {
	var kept []string
	runs := false
	for _, declaration := range strings.Split(block, ";") {
		safe, important, script := sanitizeDeclaration(declaration)
		runs = runs || script
		if safe == "" {
			continue
		}
		if important {
			safe += " !important"
		}
		kept = append(kept, safe)
	}
	return strings.Join(kept, ";"), runs
}

// sanitizeDeclaration returns one allowlisted declaration in normal form,
// whether it was marked !important, and, when it was dropped, whether it
// would have run script.
func sanitizeDeclaration(declaration string) (string, bool, bool) {
	if strings.TrimSpace(declaration) == "" {
		return "", false, false
	}
	property, raw, ok := strings.Cut(declaration, ":")
	property = strings.ToLower(strings.TrimSpace(property))
	raw = strings.Join(strings.Fields(raw), " ")
	important := cssImportant.MatchString(raw)
	raw = cssImportant.ReplaceAllString(raw, "")
	lower := strings.ToLower(raw)
	if !ok || !safeCSSProperties[property] || raw == "" || len(raw) > 200 || !safeCSSValue.MatchString(raw) ||
		negativeCSSValue.MatchString(raw) || cssCallsUnsafeFunction(lower) ||
		cssKeywordValues[property] != nil && !cssKeywordValues[property][lower] {
		return "", false, cssRuns(strings.ToLower(declaration))
	}
	return property + ": " + raw, important, false
}

// cssRuns reports CSS that runs script in some browser.
func cssRuns(css string) bool {
	for _, marker := range []string{"expression(", "javascript:", "behavior", "-moz-binding"} {
		if strings.Contains(css, marker) {
			return true
		}
	}
	return false
}

func cssCallsUnsafeFunction(value string) bool {
	rest := value
	for {
		open := strings.IndexByte(rest, '(')
		if open < 0 {
			return false
		}
		start := open
		for start > 0 && (rest[start-1] >= 'a' && rest[start-1] <= 'z' || rest[start-1] == '-') {
			start--
		}
		switch rest[start:open] {
		case "rgb", "rgba", "hsl", "hsla":
		default:
			return true
		}
		rest = rest[open+1:]
	}
}

func safeEmailLink(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https", "mailto":
		return true
	default:
		return false
	}
}
