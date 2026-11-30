// Copyright 2026 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/internal/format"
	"filippo.io/age/internal/inspect"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"golang.org/x/crypto/ssh"
)

// defaultPQCRequired is the AGE_PQC_REQUIRED value used when it is not set.
const defaultPQCRequired = "ALLOW_INSECURE"

var pqcEnv = sync.OnceValues(func() (required, warnings string) {
	required = cmp.Or(os.Getenv("AGE_PQC_REQUIRED"), defaultPQCRequired)
	switch required {
	case "YES", "ALLOW_ONLY_DECRYPT", "ALLOW_INSECURE":
	default:
		errorWithHint(fmt.Sprintf("invalid AGE_PQC_REQUIRED value %q", required),
			"the valid values are YES, ALLOW_ONLY_DECRYPT, and ALLOW_INSECURE")
	}
	warnings = os.Getenv("AGE_PQC_WARNINGS")
	switch warnings {
	case "", "VERBOSE", "SILENCE_I_KNOW_ITS_NOT_SAFE":
	default:
		errorWithHint(fmt.Sprintf("invalid AGE_PQC_WARNINGS value %q", warnings),
			"the valid values are VERBOSE and SILENCE_I_KNOW_ITS_NOT_SAFE")
	}
	return required, warnings
})

// notPostQuantum is an entry in the list of recipients that are not
// post-quantum, which is printed in warnings and errors.
type notPostQuantum struct {
	desc      string // the recipient or, when decrypting, how many of what kind
	count     int    // the number of recipients desc stands for
	algorithm string // "ECC", "RSA", "ECC or RSA", or "" if not known
}

// recipientWrapper wraps a Recipient to check if it returns the "postquantum"
// label, which is only available once it is used.
type recipientWrapper struct {
	age.Recipient
	notPQ *notPostQuantum
}

func pqcRecipients(recipients []age.Recipient) []age.Recipient {
	var wrapped []age.Recipient
	for _, r := range recipients {
		wrapped = append(wrapped, &recipientWrapper{Recipient: r})
	}
	return wrapped
}

func (r *recipientWrapper) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	required, _ := pqcEnv()

	var stanzas []*age.Stanza
	var labels []string
	var err error
	if rl, ok := r.Recipient.(age.RecipientWithLabels); ok {
		stanzas, labels, err = rl.WrapWithLabels(fileKey)
	} else {
		stanzas, err = r.Recipient.Wrap(fileKey)
	}
	if err != nil {
		return nil, nil, err
	}
	if slices.Contains(labels, "postquantum") {
		return stanzas, labels, nil
	}

	r.notPQ = &notPostQuantum{count: 1}
	switch rr := r.Recipient.(type) {
	case *age.X25519Recipient:
		r.notPQ.desc, r.notPQ.algorithm = rr.String(), "ECC"
	case *tag.Recipient:
		r.notPQ.desc, r.notPQ.algorithm = rr.String(), "ECC"
	case *agessh.Ed25519Recipient:
		r.notPQ.desc, r.notPQ.algorithm = sshKeyName(rr.String()), "ECC"
	case *agessh.RSARecipient:
		r.notPQ.desc, r.notPQ.algorithm = sshKeyName(rr.String()), "RSA"
	case *plugin.Recipient:
		name := rr.String()
		const head, tail = 40, 10
		if !strings.HasPrefix(name, "age1") {
			name = fmt.Sprintf("%q plugin identity", rr.Name())
		} else if len(name) > head+tail+len("[...]") {
			name = name[:head] + "[...]" + name[len(name)-tail:]
		}
		r.notPQ.desc = name
	default:
		r.notPQ.desc = fmt.Sprintf("%T", rr)
	}

	if required != "ALLOW_INSECURE" {
		errorWithHint("refusing to encrypt to recipients that are not post-quantum",
			append(pqcHints([]notPostQuantum{*r.notPQ}),
				"see https://age-encryption.org/pq-warning for further guidance",
				"force anyway with AGE_PQC_REQUIRED=ALLOW_INSECURE")...)
	}
	return stanzas, labels, nil
}

func sshKeyName(authorizedKey string) string {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return "SSH key"
	}
	return pk.Type() + " " + ssh.FingerprintSHA256(pk)
}

// pqcWarnRecipients takes the result of pqcRecipients, after Encrypt used it.
func pqcWarnRecipients(recipients []age.Recipient) {
	var notPQ []notPostQuantum
	for _, r := range recipients {
		if r := r.(*recipientWrapper); r.notPQ != nil {
			notPQ = append(notPQ, *r.notPQ)
		}
	}
	pqcWarn(notPQ)
}

// classicStanzaNames are the singular and plural names of the recipients with a
// stanza type known not to be post-quantum.
var classicStanzaNames = map[string][2]string{
	"X25519":          {"native X25519 recipient (age1...)", "native X25519 recipients (age1...)"},
	"ssh-ed25519":     {"SSH Ed25519 key", "SSH Ed25519 keys"},
	"ssh-rsa":         {"SSH RSA key", "SSH RSA keys"},
	"p256tagv2":       {"P-256 tagged recipient (age1tag1...)", "P-256 tagged recipients (age1tag1...)"},
	"p256tag":         {"P-256 tagged recipient (age1tag1...)", "P-256 tagged recipients (age1tag1...)"},
	"piv-p256":        {"YubiKey or Secure Enclave recipient (age1yubikey1... or age1se1...)", "YubiKey or Secure Enclave recipients (age1yubikey1... or age1se1...)"},
	"tpm-ecc":         {"TPM recipient (age1tpm1...)", "TPM recipients (age1tpm1...)"},
	"tlock":           {"tlock recipient (age1tlock1...)", "tlock recipients (age1tlock1...)"},
	"ledger-k256":     {"Ledger recipient (age1ledger1...)", "Ledger recipients (age1ledger1...)"},
	"gpg-v1":          {"GPG recipient (age1gpg1...)", "GPG recipients (age1gpg1...)"},
	"resign-pkesk-v1": {"OpenPGP card recipient (age1resign1...)", "OpenPGP card recipients (age1resign1...)"},
}

func notPostQuantumStanzas(hdr *format.Header) []notPostQuantum {
	if hdr == nil {
		// The header failed to parse, which Decrypt reports.
		return nil
	}
	stanzaNames := func(stanzaType string) [2]string {
		if names, ok := classicStanzaNames[stanzaType]; ok {
			return names
		}
		return [2]string{"unknown " + stanzaType + " recipient", "unknown " + stanzaType + " recipients"}
	}
	count := make(map[[2]string]int) // by names
	total := make(map[string]int)    // by algorithm
	for _, s := range hdr.Recipients {
		if algorithm := inspect.ClassicAlgorithm(s.Type); algorithm != "" {
			count[stanzaNames(s.Type)]++
			total[algorithm]++
		}
	}
	var notPQ []notPostQuantum
	for _, s := range hdr.Recipients {
		algorithm, names := inspect.ClassicAlgorithm(s.Type), stanzaNames(s.Type)
		n := count[names]
		if n == 0 {
			continue
		}
		delete(count, names) // list each kind once
		desc := names[0]
		if n > 1 {
			desc = fmt.Sprintf("%d %s", n, names[1])
		} else if total[algorithm] > 1 {
			desc = "1 " + names[0]
		}
		notPQ = append(notPQ, notPostQuantum{desc: desc, count: n, algorithm: algorithm})
	}
	return notPQ
}

func pqcCheckHeader(hdr *format.Header) {
	required, _ := pqcEnv()
	notPQ := notPostQuantumStanzas(hdr)
	if len(notPQ) > 0 && required == "YES" {
		errorWithHint("refusing to decrypt a file that is not encrypted to post-quantum recipients",
			append(pqcHints(notPQ),
				"see https://age-encryption.org/pq-warning for further guidance",
				"force anyway with AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT")...)
	}
}

func pqcWarnHeader(hdr *format.Header) {
	pqcWarn(notPostQuantumStanzas(hdr))
}

func pqcWarn(notPQ []notPostQuantum) {
	_, warnings := pqcEnv()
	if len(notPQ) == 0 || warnings == "SILENCE_I_KNOW_ITS_NOT_SAFE" {
		return
	}
	if warnings != "VERBOSE" {
		warningf("the encrypted file could be decrypted by a future quantum computer, " +
			"see https://age-encryption.org/pq-warning")
		return
	}
	var ecc, rsa bool
	for _, r := range notPQ {
		ecc = ecc || strings.Contains(r.algorithm, "ECC")
		rsa = rsa || strings.Contains(r.algorithm, "RSA")
	}
	warning := "the encrypted file could be decrypted by a future quantum computer"
	switch {
	case ecc && rsa:
		warning += " (or other ECC or RSA cryptanalysis)"
	case ecc:
		warning += " (or other ECC cryptanalysis)"
	case rsa:
		warning += " (or other RSA cryptanalysis)"
	}
	warningWithHint(warning, append(pqcHints(notPQ),
		"see https://age-encryption.org/pq-warning for further guidance")...)
}

func pqcHints(notPQ []notPostQuantum) []string {
	var hints []string
	for _, algorithm := range []string{"ECC", "RSA", "ECC or RSA", ""} {
		var total int
		var list []string
		for _, r := range notPQ {
			if r.algorithm == algorithm {
				total += r.count
				list = append(list, "    "+r.desc)
			}
		}
		if total == 0 {
			continue
		}
		subject, relies := "the following recipient is", "relies"
		if total > 1 {
			subject, relies = "the following recipients are", "rely"
		}
		if algorithm == "" {
			hints = append(hints, subject+" not known to be post-quantum")
		} else {
			hints = append(hints, subject+" not post-quantum, and "+relies+" only on "+
				strings.Replace(algorithm, "ECC", "Elliptic Curve Cryptography", 1))
		}
		hints = append(hints, list...)
	}
	return hints
}
