// Copyright 2023 The age Authors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package plugin

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/internal/bech32"
	"filippo.io/age/internal/format"
)

func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "age-plugin-test":
		p, _ := New("test")
		p.HandleRecipient(func(data []byte) (age.Recipient, error) {
			return testRecipient{}, nil
		})
		os.Exit(p.Main())
	case "age-plugin-testpqc":
		p, _ := New("testpqc")
		p.HandleRecipient(func(data []byte) (age.Recipient, error) {
			return testPQCRecipient{}, nil
		})
		os.Exit(p.Main())
	case "age-plugin-error":
		p, _ := New("error")
		p.HandleRecipient(func(data []byte) (age.Recipient, error) {
			return nil, errors.New("oh my, an error occurred")
		})
		p.HandleIdentity(func(data []byte) (age.Identity, error) {
			return nil, errors.New("oh my, an error occurred")
		})
		os.Exit(p.Main())
	case "age-plugin-control":
		p, _ := New("control")
		p.HandleIdentity(func(data []byte) (age.Identity, error) {
			return controlIdentity{p}, nil
		})
		os.Exit(p.Main())
	default:
		os.Exit(m.Run())
	}
}

type testRecipient struct{}

func (testRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	return []*age.Stanza{{Type: "test", Body: fileKey}}, nil
}

// controlText is sent by age-plugin-control as both a message and an error.
const controlText = "first line\n\tsecond line \x1b[2J\r\x00"

type controlIdentity struct{ p *Plugin }

func (i controlIdentity) Unwrap([]*age.Stanza) ([]byte, error) {
	if err := i.p.DisplayMessage(controlText); err != nil {
		return nil, err
	}
	return nil, errors.New(controlText)
}

type testPQCRecipient struct{}

var _ age.RecipientWithLabels = testPQCRecipient{}

func (testPQCRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	return []*age.Stanza{{Type: "test", Body: fileKey}}, nil
}

func (testPQCRecipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	return []*age.Stanza{{Type: "test", Body: fileKey}}, []string{"postquantum"}, nil
}

func TestIdentityV1NegativeIndex(t *testing.T) {
	p, err := New("test")
	if err != nil {
		t.Fatal(err)
	}
	p.HandleIdentity(func([]byte) (age.Identity, error) { return nil, nil })
	stderr := &bytes.Buffer{}
	p.SetIO(strings.NewReader("-> recipient-stanza -1 X25519\n\n"), io.Discard, stderr)
	if code := p.IdentityV1(); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	want := "unexpected file index -1, previous was -1"
	if got := stderr.String(); got != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
}

func TestPluginNameCase(t *testing.T) {
	p, err := New("MixedCase")
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "mixedcase" {
		t.Errorf("Plugin.Name = %q", p.Name())
	}
	id, err := NewIdentityWithoutData("MixedCase", &ClientUI{})
	if err != nil {
		t.Fatal(err)
	}
	if id.Name() != "mixedcase" {
		t.Errorf("Identity.Name = %q", id.Name())
	}
	if _, err := New("\u212a"); err == nil {
		t.Error("New accepted a non-ASCII name")
	}
}

func TestRequestValueEmpty(t *testing.T) {
	p, err := New("test")
	if err != nil {
		t.Fatal(err)
	}
	p.SetIO(nil, io.Discard, io.Discard)
	p.sr = format.NewStanzaReader(bufio.NewReader(strings.NewReader("-> ok\n\n")))
	value, err := p.RequestValue("prompt", true)
	if err != nil {
		t.Fatal(err)
	}
	if value != "" {
		t.Errorf("value = %q", value)
	}
}

func TestLabels(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows support is TODO")
	}
	temp := t.TempDir()
	testOnlyPluginPath = temp
	t.Cleanup(func() { testOnlyPluginPath = "" })
	ex, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(ex, filepath.Join(temp, "age-plugin-test")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(temp, "age-plugin-test"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(ex, filepath.Join(temp, "age-plugin-testpqc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(temp, "age-plugin-testpqc"), 0755); err != nil {
		t.Fatal(err)
	}

	name, err := bech32.Encode("age1test", nil)
	if err != nil {
		t.Fatal(err)
	}
	testPlugin, err := NewRecipient(name, &ClientUI{})
	if err != nil {
		t.Fatal(err)
	}
	namePQC, err := bech32.Encode("age1testpqc", nil)
	if err != nil {
		t.Fatal(err)
	}
	testPluginPQC, err := NewRecipient(namePQC, &ClientUI{})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := age.Encrypt(io.Discard, testPluginPQC); err != nil {
		t.Errorf("expected one pqc to work, got %v", err)
	}
	if _, err := age.Encrypt(io.Discard, testPluginPQC, testPluginPQC); err != nil {
		t.Errorf("expected two pqc to work, got %v", err)
	}
	if _, err := age.Encrypt(io.Discard, testPluginPQC, testPlugin); err == nil {
		t.Errorf("expected one pqc and one normal to fail")
	}
	if _, err := age.Encrypt(io.Discard, testPlugin, testPluginPQC); err == nil {
		t.Errorf("expected one pqc and one normal to fail")
	}
}

func TestNotFound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows support is TODO")
	}

	r := EncodeRecipient("nonexistentplugin", nil)
	t.Log(r)
	testPluginRecipient, err := NewRecipient(r, &ClientUI{})
	if err != nil {
		t.Fatal(err)
	}
	var e *NotFoundError
	if _, err := age.Encrypt(io.Discard, testPluginRecipient); err == nil {
		t.Errorf("expected error for nonexistent plugin")
	} else if !errors.As(err, &e) {
		t.Errorf("expected NotFoundError, got %T: %v", err, err)
	} else if e.Name != "nonexistentplugin" {
		t.Errorf("expected NotFoundError.Name to be nonexistentplugin, got %q", e.Name)
	} else if !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("expected error to wrap exec.ErrNotFound, got: %v", err)
	}

	buf := &bytes.Buffer{}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	w, err := age.Encrypt(buf, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	w.Close()

	i := EncodeIdentity("nonexistentplugin", nil)
	t.Log(i)
	testPluginIdentity, err := NewIdentity(i, &ClientUI{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.Decrypt(buf, testPluginIdentity); err == nil {
		t.Errorf("expected error for nonexistent plugin")
	} else if errors.As(err, new(*age.NoIdentityMatchError)) {
		t.Errorf("expected NotFoundError, got NoIdentityMatchError: %v", err)
	} else if !errors.As(err, &e) {
		t.Errorf("expected NotFoundError, got %T: %v", err, err)
	} else if e.Name != "nonexistentplugin" {
		t.Errorf("expected NotFoundError.Name to be nonexistentplugin, got %q", e.Name)
	} else if !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("expected error to wrap exec.ErrNotFound, got: %v", err)
	}
}

func TestPluginError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows support is TODO")
	}
	temp := t.TempDir()
	testOnlyPluginPath = temp
	t.Cleanup(func() { testOnlyPluginPath = "" })
	ex, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(ex, filepath.Join(temp, "age-plugin-error")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(temp, "age-plugin-error"), 0755); err != nil {
		t.Fatal(err)
	}

	r := EncodeRecipient("error", nil)
	testPluginRecipient, err := NewRecipient(r, &ClientUI{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.Encrypt(io.Discard, testPluginRecipient); err == nil {
		t.Errorf("expected error from plugin")
	} else if !strings.Contains(err.Error(), "oh my, an error occurred") {
		t.Errorf("expected plugin error, got: %v", err)
	}

	buf := &bytes.Buffer{}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	w, err := age.Encrypt(buf, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	w.Close()

	i := EncodeIdentity("error", nil)
	testPluginIdentity, err := NewIdentity(i, &ClientUI{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.Decrypt(buf, testPluginIdentity); err == nil {
		t.Errorf("expected error from plugin")
	} else if !strings.Contains(err.Error(), "oh my, an error occurred") {
		t.Errorf("expected plugin error, got: %v", err)
	}
}

func TestControlCharacters(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows support is TODO")
	}
	temp := t.TempDir()
	testOnlyPluginPath = temp
	t.Cleanup(func() { testOnlyPluginPath = "" })
	ex, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Link(ex, filepath.Join(temp, "age-plugin-control")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(temp, "age-plugin-control"), 0755); err != nil {
		t.Fatal(err)
	}

	buf := &bytes.Buffer{}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	w, err := age.Encrypt(buf, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	w.Close()

	// Newlines and tabs are preserved, other control characters are replaced.
	const want = "first line\n\tsecond line \uFFFD[2J\uFFFD\uFFFD"

	var messages []string
	printf := func(format string, v ...any) {
		messages = append(messages, fmt.Sprintf(format, v...))
	}
	ui := NewTerminalUI(printf, printf)
	ui.WaitTimer = nil
	testPluginIdentity, err := NewIdentity(EncodeIdentity("control", nil), ui)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.Decrypt(buf, testPluginIdentity); err == nil {
		t.Errorf("expected error from plugin")
	} else if got, want := err.Error(), "control plugin: "+want; got != want {
		t.Errorf("plugin error = %q, want %q", got, want)
	}
	if want := []string{"control plugin: " + want}; !slices.Equal(messages, want) {
		t.Errorf("plugin messages = %q, want %q", messages, want)
	}
}

type mockConn struct {
	io.Reader
}

func (mockConn) Write(p []byte) (int, error) {
	return len(p), nil
}

type repeatingReader struct {
	prefix  []byte
	pattern []byte
	pos     int
	read    int
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	n := 0
	if len(r.prefix) > 0 {
		k := copy(p, r.prefix)
		r.prefix = r.prefix[k:]
		n += k
	}
	for n < len(p) {
		k := copy(p[n:], r.pattern[r.pos:])
		r.pos = (r.pos + k) % len(r.pattern)
		n += k
	}
	r.read += n
	return n, nil
}

func TestPluginOutputSizeLimit(t *testing.T) {
	bodyLine := []byte(strings.Repeat("A", 64) + "\n")

	t.Run("Identity.Unwrap stops unbounded file-key stream", func(t *testing.T) {
		id, err := NewIdentityWithoutData("hog", &ClientUI{})
		if err != nil {
			t.Fatal(err)
		}
		stream := &repeatingReader{
			prefix:  []byte("-> file-key 0\n"),
			pattern: bodyLine,
		}
		_, err = id.unwrapWithConn(mockConn{stream}, []*age.Stanza{{Type: "test"}})
		if !errors.Is(err, errPluginOutputExceeded) {
			t.Fatalf("unwrapWithConn error = %v, want errors.Is(_, errPluginOutputExceeded)", err)
		}
		if stream.read > maxPluginOutputBytes+bufio.NewReader(nil).Size() {
			t.Fatalf("read %d bytes from unbounded stream, want <= limit + buffer", stream.read)
		}
	})

	t.Run("Recipient.WrapWithLabels stops unbounded recipient-stanza stream", func(t *testing.T) {
		r, err := NewRecipient(EncodeRecipient("hog", nil), &ClientUI{})
		if err != nil {
			t.Fatal(err)
		}
		stream := &repeatingReader{
			prefix:  []byte("-> recipient-stanza 0 test\n"),
			pattern: bodyLine,
		}
		_, _, err = r.wrapWithConn(mockConn{stream}, make([]byte, 16))
		if !errors.Is(err, errPluginOutputExceeded) {
			t.Fatalf("wrapWithConn error = %v, want errors.Is(_, errPluginOutputExceeded)", err)
		}
		if stream.read > maxPluginOutputBytes+bufio.NewReader(nil).Size() {
			t.Fatalf("read %d bytes from unbounded stream, want <= limit + buffer", stream.read)
		}
	})

	t.Run("Identity.Unwrap and Recipient.WrapWithLabels succeed within limit", func(t *testing.T) {
		wantKey := bytes.Repeat([]byte{0x42}, 16)
		var unwrapResp bytes.Buffer
		_ = (&format.Stanza{Type: "file-key", Args: []string{"0"}, Body: wantKey}).Marshal(&unwrapResp)
		_ = (&format.Stanza{Type: "done"}).Marshal(&unwrapResp)

		id, err := NewIdentityWithoutData("ok", &ClientUI{})
		if err != nil {
			t.Fatal(err)
		}
		gotKey, err := id.unwrapWithConn(mockConn{&unwrapResp}, []*age.Stanza{{Type: "test"}})
		if err != nil {
			t.Fatalf("unwrapWithConn unexpected error: %v", err)
		}
		if !bytes.Equal(gotKey, wantKey) {
			t.Fatalf("got key %x, want %x", gotKey, wantKey)
		}

		var wrapResp bytes.Buffer
		_ = (&format.Stanza{Type: "recipient-stanza", Args: []string{"0", "test"}, Body: []byte("wrapped")}).Marshal(&wrapResp)
		_ = (&format.Stanza{Type: "done"}).Marshal(&wrapResp)

		rec, err := NewRecipient(EncodeRecipient("ok", nil), &ClientUI{})
		if err != nil {
			t.Fatal(err)
		}
		stanzas, _, err := rec.wrapWithConn(mockConn{&wrapResp}, wantKey)
		if err != nil {
			t.Fatalf("wrapWithConn unexpected error: %v", err)
		}
		if len(stanzas) != 1 || stanzas[0].Type != "test" || string(stanzas[0].Body) != "wrapped" {
			t.Fatalf("unexpected stanzas: %+v", stanzas)
		}
	})
}
