package service

import (
	"regexp"
	"strings"
)

// The reader shows message HTML inside a shadow root, which confines a
// message's own <style> rules to the message. The stylesheet sanitizer keeps
// the rules that only restyle the message: plain selectors, @media blocks,
// and the declarations sanitizeCSS allows in style attributes. It drops
// everything that loads a resource (@import, @font-face, url()), the rules
// that reach outside the shadow root (:host, ::slotted, ::part), and every
// other at-rule.

const (
	// maxMessageStylesheet bounds the style text one message keeps.
	maxMessageStylesheet = 128 << 10
	// maxStylesheetDepth bounds nested @media blocks.
	maxStylesheetDepth = 3
)

// readerCanvasSelector is the element the reader puts message HTML in; a
// message's html, body, and :root rules apply to it instead.
const readerCanvasSelector = ".rich-message-canvas"

var (
	safeSelector     = regexp.MustCompile(`^[a-zA-Z0-9_\-.#:\s>+~*\[\]="'()^$|,%/]+$`)
	safeMediaQuery   = regexp.MustCompile(`^[a-zA-Z0-9\s():,.\-/]+$`)
	cssFunctionCall  = regexp.MustCompile(`[a-zA-Z0-9_\-]\(`)
	documentSelector = regexp.MustCompile(`(?i)(^|[\s>+~(,])(html|body|:root)\b`)
	htmlBodySelector = regexp.MustCompile(`(?i)\bhtml\s*>?\s*body\b`)
	selectorEscapes  = []string{":host", "::slotted", "::part", "\\", "/*", "<", "@"}
)

// sanitizeStylesheet returns the rules of one <style> element that the
// reader may apply to the message, and reports whether a dropped rule would
// have run script.
func sanitizeStylesheet(text string) (string, bool) {
	text = stripCSSComments(text)
	// The legacy <!-- and --> markers around style text are ignored by CSS.
	text = strings.NewReplacer("<!--", " ", "-->", " ").Replace(text)
	var output strings.Builder
	active := sanitizeRules(text, 0, &output)
	return output.String(), active
}

func sanitizeRules(text string, depth int, output *strings.Builder) bool {
	active := false
	for rest := text; ; {
		rest = strings.TrimSpace(rest)
		if rest == "" {
			return active
		}
		prelude, block, hasBlock, next := nextCSSRule(rest)
		rest = next
		prelude = strings.TrimSpace(prelude)
		if !hasBlock {
			continue // @charset, @import, @namespace, or a stray declaration
		}
		if strings.HasPrefix(prelude, "@") {
			name, query, _ := strings.Cut(prelude[1:], " ")
			if strings.EqualFold(name, "media") && depth < maxStylesheetDepth && safeMediaCondition(query) {
				var inner strings.Builder
				active = sanitizeRules(block, depth+1, &inner) || active
				if inner.Len() > 0 {
					output.WriteString("@media " + strings.Join(strings.Fields(query), " ") + "{" + inner.String() + "}")
				}
			} else {
				active = active || cssRuns(strings.ToLower(block))
			}
			continue
		}
		selector, ok := sanitizeSelector(prelude)
		if !ok || strings.Contains(block, "{") {
			active = active || cssRuns(strings.ToLower(block))
			continue
		}
		declarations, runs := sanitizeDeclarations(block)
		active = active || runs
		if declarations != "" {
			output.WriteString(selector + "{" + declarations + "}")
		}
	}
}

// nextCSSRule splits off the first rule: its prelude, the text of its block
// without the braces, and the remaining text. A rule ended by a semicolon
// before any block has no block.
func nextCSSRule(text string) (prelude, block string, hasBlock bool, rest string) {
	var quote byte
	depth, start := 0, -1
	for index := 0; index < len(text); index++ {
		character := text[index]
		switch {
		case quote != 0:
			if character == '\\' {
				index++
			} else if character == quote {
				quote = 0
			}
		case character == '"' || character == '\'':
			quote = character
		case character == ';' && depth == 0:
			return text[:index], "", false, text[index+1:]
		case character == '{':
			if depth == 0 {
				start = index
			}
			depth++
		case character == '}':
			if depth == 0 {
				return "", "", false, text[index+1:] // a stray closing brace
			}
			if depth--; depth == 0 {
				return text[:start], text[start+1 : index], true, text[index+1:]
			}
		}
	}
	return text, "", false, "" // unterminated: dropped, as browsers do
}

// sanitizeSelector keeps a selector made of type, class, id, attribute,
// combinator, and pseudo-class parts, and points html, body, and :root at
// the reader's canvas.
func sanitizeSelector(selector string) (string, bool) {
	selector = strings.Join(strings.Fields(selector), " ")
	if selector == "" || len(selector) > 1000 || !safeSelector.MatchString(selector) {
		return "", false
	}
	lower := strings.ToLower(selector)
	for _, escape := range selectorEscapes {
		if strings.Contains(lower, escape) {
			return "", false
		}
	}
	selector = htmlBodySelector.ReplaceAllString(selector, "body")
	selector = documentSelector.ReplaceAllString(selector, "${1}"+readerCanvasSelector)
	return selector, true
}

// safeMediaCondition accepts media types and feature tests such as
// "only screen and (max-width:600px)", but no function calls. Color-scheme
// rules are left out: the reader shows every message on its own light
// canvas, and a message's dark theme would only partly apply over it.
func safeMediaCondition(query string) bool {
	query = strings.TrimSpace(query)
	return query != "" && safeMediaQuery.MatchString(query) && !cssFunctionCall.MatchString(query) &&
		!strings.Contains(strings.ToLower(query), "prefers-color-scheme")
}

func stripCSSComments(text string) string {
	var output strings.Builder
	for {
		start := strings.Index(text, "/*")
		if start < 0 {
			output.WriteString(text)
			return output.String()
		}
		output.WriteString(text[:start])
		end := strings.Index(text[start+2:], "*/")
		if end < 0 {
			return output.String()
		}
		output.WriteByte(' ')
		text = text[start+2+end+2:]
	}
}
