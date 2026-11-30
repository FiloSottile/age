package inspect

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"

	"filippo.io/age/armor"
	"filippo.io/age/internal/format"
	"filippo.io/age/internal/stream"
)

type Metadata struct {
	Version     string   `json:"version"`
	Postquantum string   `json:"postquantum"` // "yes" or "no" or "unknown"
	Armor       bool     `json:"armor"`
	StanzaTypes []string `json:"stanza_types"`
	Sizes       struct {
		Header   int64 `json:"header"`
		Armor    int64 `json:"armor"`
		Overhead int64 `json:"overhead"`
		// Currently, we don't do any padding, so MinPayload == MaxPayload and
		// MinPadding == MaxPadding == 0, but that might change in the future.
		MinPayload int64 `json:"min_payload"`
		MaxPayload int64 `json:"max_payload"`
		MinPadding int64 `json:"min_padding"`
		MaxPadding int64 `json:"max_padding"`
	} `json:"sizes"`
}

// classicStanzas maps the recipient stanza types known not to be post-quantum
// to the public key algorithm they rely on.
var classicStanzas = map[string]string{
	"X25519":      "ECC",
	"ssh-ed25519": "ECC",
	"p256tagv2":   "ECC",
	"p256tag":     "ECC",
	"piv-p256":    "ECC", // age-plugin-yubikey, age-plugin-se
	"tpm-ecc":     "ECC", // age-plugin-tpm
	"tlock":       "ECC", // tlock, age-plugin-tlock (BLS12-381 pairings)
	"ledger-k256": "ECC", // age-plugin-ledger
	"ssh-rsa":     "RSA",
	// OpenPGP public key encryption, where the algorithm depends on the key.
	"gpg-v1":          "ECC or RSA", // age-plugin-gpg
	"resign-pkesk-v1": "ECC or RSA", // age-plugin-resign
}

// postquantumStanzas are the recipient stanza types known to be post-quantum.
var postquantumStanzas = map[string]bool{
	"mlkem768x25519":              true,
	"scrypt":                      true,
	"mlkem768p256tagv2":           true,
	"mlkem768p256tag":             true,
	"age-encryption.org/fido2prf": true, // typage, age-plugin-fido2prf (symmetric)
	"fido":                        true, // age-plugin-fido (symmetric)
	"sntrup761x25519":             true, // age-plugin-sntrup761x25519
}

// ClassicAlgorithm returns the public key algorithm that a recipient stanza type
// relies on ("ECC", "RSA", or "ECC or RSA" if it can be either), if the type is
// known not to be post-quantum. Otherwise, it returns the empty string.
func ClassicAlgorithm(stanzaType string) string {
	return classicStanzas[stanzaType]
}

// Postquantum reports whether a file with the given recipient stanza types is
// secure against quantum computers.
//
// It returns "no" if any of the stanza types is known not to be post-quantum,
// otherwise "unknown" if any of them is not recognized, and otherwise "yes".
//
// Types ending in "-grease" are ignored. They are random stanzas that rage adds
// to exercise the handling of unrecognized recipient types.
func Postquantum(stanzaTypes []string) string {
	pq := "yes"
	for _, t := range stanzaTypes {
		switch {
		case ClassicAlgorithm(t) != "":
			return "no"
		case strings.HasSuffix(t, "-grease"):
		case !postquantumStanzas[t]:
			pq = "unknown"
		}
	}
	return pq
}

func Inspect(r io.Reader, fileSize int64) (*Metadata, error) {
	data := &Metadata{
		Version: "age-encryption.org/v1",
	}

	tr := &trackReader{r: r}
	br := bufio.NewReader(tr)
	const maxWhitespace = 1024
	start, _ := br.Peek(maxWhitespace + len(armor.Header))
	if strings.HasPrefix(string(bytes.TrimSpace(start)), armor.Header) {
		r = armor.NewReader(br)
		data.Armor = true
	} else {
		r = br
	}

	hdr, rest, err := format.Parse(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read header: %w", err)
	}

	buf := &bytes.Buffer{}
	if err := hdr.Marshal(buf); err != nil {
		return nil, fmt.Errorf("failed to re-serialize header: %w", err)
	}
	data.Sizes.Header = int64(buf.Len())

	for _, s := range hdr.Recipients {
		data.StanzaTypes = append(data.StanzaTypes, s.Type)
	}
	data.Postquantum = Postquantum(data.StanzaTypes)

	// If fileSize is not provided, or if it's the size of the armored file
	// (which can have LF or CRLF line endings, varying its size), read to
	// the end to determine it.
	if fileSize == -1 || data.Armor {
		n, err := io.Copy(io.Discard, rest)
		if err != nil {
			return nil, fmt.Errorf("failed to read rest of file: %w", err)
		}
		fileSize = data.Sizes.Header + n
		if !tr.done {
			panic("trackReader not done after io.Copy")
		}
		if tr.count != fileSize && !data.Armor {
			panic("trackReader count mismatch")
		}
		data.Sizes.Armor = tr.count - fileSize
	}
	data.Sizes.Overhead, err = streamOverhead(fileSize - data.Sizes.Header)
	if err != nil {
		return nil, fmt.Errorf("failed to compute stream overhead: %w", err)
	}
	data.Sizes.MinPayload = fileSize - data.Sizes.Header - data.Sizes.Overhead
	data.Sizes.MaxPayload = data.Sizes.MinPayload
	return data, nil
}

type trackReader struct {
	r     io.Reader
	count int64
	done  bool
}

func (tr *trackReader) Read(p []byte) (int, error) {
	if tr.done {
		return 0, io.EOF
	}
	n, err := tr.r.Read(p)
	tr.count += int64(n)
	if err == io.EOF {
		tr.done = true
	}
	return n, err
}

func streamOverhead(payloadSize int64) (int64, error) {
	const streamNonceSize = 16
	if payloadSize < streamNonceSize {
		return 0, fmt.Errorf("encrypted size too small: %d", payloadSize)
	}
	encryptedSize := payloadSize - streamNonceSize
	plaintextSize, err := stream.PlaintextSize(encryptedSize)
	if err != nil {
		return 0, err
	}
	return payloadSize - plaintextSize, nil
}
