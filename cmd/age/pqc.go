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

// classicRecipient is a recipient that is not post-quantum. When decrypting,
// it stands for count recipients of the same kind.
type classicRecipient struct {
	name, plural string
	count        int
	algorithm    string // "ECC", "RSA", "ECC or RSA", or "" if not known
}

// pqcRecipient wraps a Recipient to check if it returns the "postquantum"
// label, which is only available once it is used.
type pqcRecipient struct {
	age.Recipient
	classic *classicRecipient
}

func pqcRecipients(recipients []age.Recipient) []age.Recipient {
	var wrapped []age.Recipient
	for _, r := range recipients {
		wrapped = append(wrapped, &pqcRecipient{Recipient: r})
	}
	return wrapped
}

func (r *pqcRecipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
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

	r.classic = &classicRecipient{}
	switch rr := r.Recipient.(type) {
	case *age.X25519Recipient:
		r.classic.name, r.classic.algorithm = rr.String(), "ECC"
	case *tag.Recipient:
		r.classic.name, r.classic.algorithm = rr.String(), "ECC"
	case *agessh.Ed25519Recipient:
		r.classic.name, r.classic.algorithm = sshKeyName(rr.String()), "ECC"
	case *agessh.RSARecipient:
		r.classic.name, r.classic.algorithm = sshKeyName(rr.String()), "RSA"
	case *plugin.Recipient:
		name := rr.String()
		const head, tail = 40, 10
		if !strings.HasPrefix(name, "age1") {
			name = fmt.Sprintf("%q plugin identity", rr.Name())
		} else if len(name) > head+tail+len("[...]") {
			name = name[:head] + "[...]" + name[len(name)-tail:]
		}
		r.classic.name = name
	default:
		r.classic.name = fmt.Sprintf("%T", rr)
	}

	if required != "ALLOW_INSECURE" {
		errorWithHint("refusing to encrypt to recipients that are not post-quantum",
			append(pqcHints([]classicRecipient{*r.classic}),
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
	var classic []classicRecipient
	for _, r := range recipients {
		if r := r.(*pqcRecipient); r.classic != nil {
			classic = append(classic, *r.classic)
		}
	}
	pqcWarn(classic)
}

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

func classicStanzas(hdr *format.Header) []classicRecipient {
	if hdr == nil {
		// The header failed to parse, which Decrypt reports.
		return nil
	}
	var classic []classicRecipient
	for _, s := range hdr.Recipients {
		algorithm := inspect.ClassicAlgorithm(s.Type)
		if algorithm == "" {
			continue
		}
		name, plural := s.Type+" recipient", s.Type+" recipients"
		if names, ok := classicStanzaNames[s.Type]; ok {
			name, plural = names[0], names[1]
		}
		if i := slices.IndexFunc(classic, func(c classicRecipient) bool { return c.name == name }); i >= 0 {
			classic[i].count++
			continue
		}
		classic = append(classic, classicRecipient{name: name, plural: plural, count: 1, algorithm: algorithm})
	}
	return classic
}

func pqcCheckHeader(hdr *format.Header) {
	required, _ := pqcEnv()
	classic := classicStanzas(hdr)
	if len(classic) > 0 && required == "YES" {
		errorWithHint("refusing to decrypt a file that is not encrypted to post-quantum recipients",
			append(pqcHints(classic),
				"see https://age-encryption.org/pq-warning for further guidance",
				"force anyway with AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT")...)
	}
}

func pqcWarnHeader(hdr *format.Header) {
	pqcWarn(classicStanzas(hdr))
}

func pqcWarn(classic []classicRecipient) {
	_, warnings := pqcEnv()
	if len(classic) == 0 || warnings == "SILENCE_I_KNOW_ITS_NOT_SAFE" {
		return
	}
	if warnings != "VERBOSE" {
		warningf("the encrypted file could be decrypted by a future quantum computer, " +
			"see https://age-encryption.org/pq-warning")
		return
	}
	var ecc, rsa bool
	for _, c := range classic {
		ecc = ecc || strings.Contains(c.algorithm, "ECC")
		rsa = rsa || strings.Contains(c.algorithm, "RSA")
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
	warningWithHint(warning, append(pqcHints(classic),
		"see https://age-encryption.org/pq-warning for further guidance")...)
}

func pqcHints(classic []classicRecipient) []string {
	var hints []string
	for _, algorithm := range []string{"ECC", "RSA", "ECC or RSA", ""} {
		var total int
		for _, c := range classic {
			if c.algorithm == algorithm {
				total += max(c.count, 1)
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
		for _, c := range classic {
			switch {
			case c.algorithm != algorithm:
			case c.count > 1:
				hints = append(hints, fmt.Sprintf("    %d %s", c.count, c.plural))
			case c.count == 1 && total > 1:
				hints = append(hints, "    1 "+c.name)
			default:
				hints = append(hints, "    "+c.name)
			}
		}
	}
	return hints
}
