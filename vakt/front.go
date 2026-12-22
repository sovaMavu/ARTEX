package vakt

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// front is what the site's front page is recognised by, from the first good look.
type front struct {
	Word    string `json:"word"`
	TextLen int    `json:"textLen"`
}

const (
	// minFrontText: a page with less text than this at the first look (one that is
	// drawn by script, say) cannot be called short later.
	minFrontText = 200
	// shortFront: the page counts as short under this share (1/n) of its first length.
	shortFront = 10
)

// wrongTitle is what a title or main heading says when the site's own page is gone.
var wrongTitle = regexp.MustCompile(`(?i)error establishing a database|database (?:connection )?error|databasefeil|databaseforbindelse` +
	`|(?:account|website|site) (?:has been |is )?suspended` +
	`|domain (?:name )?(?:is |has been )?(?:parked|for sale)|parked domain|domenet er (?:parkert|til salgs)` +
	`|^index of /` +
	`|(?:coming|opening) soon|(?:kommer|åpner) snart`)

// frontPage is the text a visitor reads in a page's source.
type frontPage struct {
	Title, Heading, Text string
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }

func readFront(source string) frontPage {
	var p frontPage
	var text, heading strings.Builder
	in := "" // the open element whose text is not body text
	z := html.NewTokenizer(strings.NewReader(source))
	for {
		switch z.Next() {
		case html.ErrorToken: // the end
			p.Heading, p.Text = squeeze(heading.String()), squeeze(text.String())
			return p
		case html.StartTagToken:
			name, _ := z.TagName()
			switch n := string(name); n {
			case "script", "style", "noscript", "template", "title", "h1":
				if in == "" {
					in = n
				}
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == in {
				in = ""
			}
		case html.TextToken:
			t := string(z.Text()) + " "
			switch in {
			case "title":
				if p.Title == "" { // a later one belongs to an inline SVG
					p.Title = squeeze(t)
				}
			case "h1":
				heading.WriteString(t)
				text.WriteString(t)
			case "":
				text.WriteString(t)
			}
		}
	}
}

func (p frontPage) has(word string) bool {
	return strings.Contains(strings.ToLower(p.Title+" "+p.Text), strings.ToLower(word))
}

// pickWord is the first candidate the page shows, else the longest word of the
// title; "" when there is neither.
func pickWord(candidates []string, p frontPage) string {
	for _, c := range candidates {
		if c = squeeze(c); p.has(c) {
			return c
		}
	}
	best := ""
	for _, w := range strings.FieldsFunc(p.Title, func(r rune) bool { return !unicode.IsLetter(r) }) {
		if n := utf8.RuneCountInString(w); n >= 4 && n > utf8.RuneCountInString(best) {
			best = w
		}
	}
	return best
}

// lockedShop reports whether the request ended on Shopify's password page.
func lockedShop(finalURL, startURL string) bool {
	end := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/password")
	}
	return end(finalURL) && !end(startURL)
}

// lookAtFront says why the answer is not the site's own front page, or "". The
// first good look stores what the page is recognised by. A page is wrong only
// when its word is gone and something else is wrong as well, so a new slogan
// alone raises nothing. A locked shop is wrong whatever it says: the password
// page usually shows the shop's name. p gets the word, and the title of a wrong
// page.
func (s *Service) lookAtFront(st *site, r httpGetResult, p map[string]any) (string, error) {
	if ct := r.Headers["content-type"]; r.StoppedOutOfScope || (ct != "" && !strings.Contains(ct, "html")) {
		return "", nil
	}
	page := readFront(r.Body)
	size := utf8.RuneCountInString(page.Text)
	reason := ""
	switch {
	case lockedShop(r.FinalURL, st.StartURL):
		reason = "shop_locked"
	case wrongTitle.MatchString(page.Title) || wrongTitle.MatchString(page.Heading):
		reason = "error_title"
	}
	if st.Front == nil {
		if reason != "" {
			return "", nil // not the site's own page: nothing to recognise it by yet
		}
		word := pickWord(st.Config.FrontWords, page)
		if word == "" {
			return "", nil
		}
		p["word"] = word
		raw, err := json.Marshal(front{Word: word, TextLen: size})
		if err != nil {
			return "", err
		}
		_, err = s.db.Exec(`UPDATE vakt_sites SET front=$2 WHERE site_id=$1`, st.ID, raw)
		return "", err
	}
	p["word"] = st.Front.Word
	if reason != "shop_locked" && page.has(st.Front.Word) {
		return "", nil
	}
	if reason == "" && !r.BodyTruncated && st.Front.TextLen >= minFrontText && size*shortFront < st.Front.TextLen {
		reason = "short_text"
	}
	if reason != "" {
		p["title"] = cut(page.Title, 200)
	}
	return reason, nil
}
