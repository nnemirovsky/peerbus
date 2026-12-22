package oauthtest

import (
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	formRE  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputRE = regexp.MustCompile(`(?is)<input\b([^>]*)>`)
	attrRE  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9-]*)="([^"]*)"`)
	metaRE  = regexp.MustCompile(`(?is)<meta\b([^>]*)>`)
	linkRE  = regexp.MustCompile(`(?is)<a\b([^>]*)>`)
	codeRE  = regexp.MustCompile(`(?is)<p class="code">(.*?)</p>`)
	noteRE  = regexp.MustCompile(`(?is)<p class="notice">(.*?)</p>`)
	h1RE    = regexp.MustCompile(`(?is)<h1>(.*?)</h1>`)
	paraRE  = regexp.MustCompile(`(?is)<p(?:\s[^>]*)?>(.*?)</p>`)
	tagRE   = regexp.MustCompile(`(?s)<[^>]*>`)
)

// form is a form of a page: where it posts and the fields it holds, hidden
// ones included.
type form struct {
	Action string
	Fields map[string]string
}

// attrs returns the double-quoted attributes of a tag, unescaped.
func attrs(tag string) map[string]string {
	out := make(map[string]string)
	for _, m := range attrRE.FindAllStringSubmatch(tag, -1) {
		out[strings.ToLower(m[1])] = html.UnescapeString(m[2])
	}
	return out
}

// parseForms returns the forms of an HTML page the broker rendered.
func parseForms(body string) []form {
	var forms []form
	for _, m := range formRE.FindAllStringSubmatch(body, -1) {
		f := form{Action: attrs(m[1])["action"], Fields: make(map[string]string)}
		for _, in := range inputRE.FindAllStringSubmatch(m[2], -1) {
			a := attrs(in[1])
			if a["name"] != "" {
				f.Fields[a["name"]] = a["value"]
			}
		}
		forms = append(forms, f)
	}
	return forms
}

// findForm returns the form whose action path ends in suffix.
func findForm(forms []form, suffix string) (form, bool) {
	for _, f := range forms {
		path := f.Action
		if u, err := url.Parse(f.Action); err == nil {
			path = u.Path
		}
		if strings.HasSuffix(path, suffix) {
			return f, true
		}
	}
	return form{}, false
}

// findLink returns the href of the first link of a page whose path ends in
// suffix.
func findLink(body, suffix string) (string, bool) {
	for _, m := range linkRE.FindAllStringSubmatch(body, -1) {
		href := attrs(m[1])["href"]
		path := href
		if u, err := url.Parse(href); err == nil {
			path = u.Path
		}
		if href != "" && strings.HasSuffix(path, suffix) {
			return href, true
		}
	}
	return "", false
}

// metaRefresh returns the seconds and the target of the meta refresh of a
// page. The target is empty for a page that only reloads itself.
func metaRefresh(body string) (seconds int, target string, ok bool) {
	for _, m := range metaRE.FindAllStringSubmatch(body, -1) {
		a := attrs(m[1])
		if !strings.EqualFold(a["http-equiv"], "refresh") {
			continue
		}
		head, rest, hasURL := strings.Cut(a["content"], ";")
		seconds, _ = strconv.Atoi(strings.TrimSpace(head))
		if hasURL {
			rest = strings.TrimSpace(rest)
			if len(rest) >= 4 && strings.EqualFold(rest[:4], "url=") {
				target = rest[4:]
			}
		}
		return seconds, target, true
	}
	return 0, "", false
}

// text returns the text of an HTML fragment: tags dropped, entities
// unescaped, white space collapsed.
func text(fragment string) string {
	return strings.Join(strings.Fields(html.UnescapeString(tagRE.ReplaceAllString(fragment, " "))), " ")
}

// userCode returns the device user code of a wait page.
func userCode(body string) string {
	if m := codeRE.FindStringSubmatch(body); m != nil {
		return text(m[1])
	}
	return ""
}

// notice returns the notice line of a page.
func notice(body string) string {
	if m := noteRE.FindStringSubmatch(body); m != nil {
		return text(m[1])
	}
	return ""
}

// summary returns the heading and the first paragraph of a page, for the
// error of a page the harness cannot go on from.
func summary(body string) (heading, para string) {
	if m := h1RE.FindStringSubmatch(body); m != nil {
		heading = text(m[1])
	}
	if m := paraRE.FindStringSubmatch(body); m != nil {
		para = text(m[1])
	}
	return heading, para
}
