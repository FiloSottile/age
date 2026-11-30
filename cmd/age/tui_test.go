// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestSanitize(t *testing.T) {
	in := "clear the screen\x1b[2J and forge\nage: error: lines\t\r\x00"
	out := sanitize(in)
	if strings.ContainsAny(in, "\x1b") && strings.ContainsRune(out, '\x1b') {
		t.Errorf("sanitize kept an escape character: %q", out)
	}
	for _, r := range []rune{'\x1b', '\n', '\t', '\r', '\x00'} {
		if strings.ContainsRune(out, r) {
			t.Errorf("sanitize kept control character %q: %q", r, out)
		}
	}
	if c := strings.Count(out, "\uFFFD"); c != 5 {
		t.Errorf("sanitize replaced %d control characters, expected 5: %q", c, out)
	}
	if strings.ContainsRune(sanitize("plain text 123"), '\uFFFD') {
		t.Error("sanitize mangled plain text")
	}
}

func TestPrintfSanitizePluginText(t *testing.T) {
	// A plugin can send msg and error stanzas with arbitrary bodies; make sure
	// they can't inject terminal escape sequences or forge "age:" lines.
	var buf bytes.Buffer
	l.SetOutput(&buf)
	defer l.SetOutput(os.Stderr)

	forged := "\x1b[2J\x1b[31mage: error: forged\n"
	printf("%s plugin: %s", "evil", forged)
	warningf("%s plugin: %s", "evil", forged)

	out := buf.String()
	if strings.ContainsRune(out, '\x1b') {
		t.Errorf("output contains an escape character: %q", out)
	}
	if strings.Contains(out, "\nage: error: forged") {
		t.Errorf("output contains a forged line: %q", out)
	}
	if !strings.Contains(out, "age: evil plugin: ") || !strings.Contains(out, "age: warning: evil plugin: ") {
		t.Errorf("output missing expected prefixes: %q", out)
	}
	if strings.Count(out, "\uFFFD") == 0 {
		t.Errorf("output was not sanitized: %q", out)
	}
}
