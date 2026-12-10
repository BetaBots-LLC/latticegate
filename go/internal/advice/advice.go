// Package advice holds the rule every error message of the module keeps
// (AGENTS.md, rule 7), for the tests of every package: a message says what
// went wrong and then what to do next, and it never recommends first a
// setting that weakens a check (the rule the npm package's test/advice.ts
// keeps). Tests pass every message they produce to Check.
package advice

import (
	"regexp"
	"strings"
	"testing"
)

// nextStep matches the words a next step is written with.
var nextStep = regexp.MustCompile(`(?i)\b(pass|use|set|remove|add|check|retry|refuse|fix|issue|configure|make|` +
	`leave|keep|run|give|name|write|publish|choose|report|must|synchroni[sz]e|build|take|serve|flatten|put|` +
	`mount|copy|decode|restore|rotate|call|raise|change|send|import|export|install|wait|treat|have|ask|` +
	`replace|retire|drop|get|look|store|move|mark|sign|try|follow|return|point|list|split)\b`)

// weakening are settings that widen what a verifier accepts: a message may
// name one only as a conditional alternative ("only if ..."), never as the
// first thing to do.
var weakening = []string{"AnyAudience", "DangerouslyAllowHTTP", "AllowRedirects", "MaxTokenLength",
	"add it to Algorithms", "Add the keys' algorithm to Algorithms"}

// Check fails t unless message has a description and then a next step, and
// recommends no weakening setting first.
func Check(t testing.TB, message string) {
	t.Helper()
	start := firstOf(message, []string{"; ", ": ", ". "}, 0)
	if start == len(message) {
		t.Errorf("the message says what went wrong but not what to do next (no \"; \", \": \" or \". \"): %s", message)
		return
	}
	if !nextStep.MatchString(message[start:]) {
		t.Errorf("the message gives no next step after its description: %s", message)
	}
	firstEnd := firstOf(message, []string{". ", "; ", "(", ")"}, start+2)
	for _, name := range weakening {
		for i := strings.Index(message, name); i >= 0; i = indexFrom(message, name, i+len(name)) {
			// Before the advice is the description; "remove X" is no widening.
			if i < start || strings.HasSuffix(strings.ToLower(message[:i]), "remove ") {
				continue
			}
			sentence := sentenceAround(message, i)
			if i < firstEnd || !strings.Contains(strings.ToLower(sentence), "if ") {
				t.Errorf("the message recommends %s first or without a condition: %s", name, message)
			}
		}
	}
}

func firstOf(text string, marks []string, from int) int {
	best := len(text)
	for _, mark := range marks {
		if from > len(text) {
			break
		}
		if i := strings.Index(text[from:], mark); i >= 0 && from+i < best {
			best = from + i
		}
	}
	return best
}

func indexFrom(text, sub string, from int) int {
	if from > len(text) {
		return -1
	}
	i := strings.Index(text[from:], sub)
	if i < 0 {
		return -1
	}
	return from + i
}

func sentenceAround(text string, i int) string {
	start := 0
	for _, mark := range []string{". ", "; "} {
		if j := strings.LastIndex(text[:i], mark); j >= 0 && j+2 > start {
			start = j + 2
		}
	}
	end := firstOf(text, []string{". ", "; "}, i)
	return text[start:end]
}
