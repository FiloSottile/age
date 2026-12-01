// Copyright 2025 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tagtest

import (
	"crypto/ecdh"
	"crypto/subtle"
	"fmt"

	"filippo.io/age"
	"filippo.io/age/internal/format"
	"filippo.io/age/tag"
	"filippo.io/hpke"
	"filippo.io/nistec"
)

type ClassicIdentity struct {
	k hpke.PrivateKey
}

var _ age.Identity = &ClassicIdentity{}

func NewClassicIdentity(seed string) *ClassicIdentity {
	k, err := hpke.DHKEM(ecdh.P256()).DeriveKeyPair([]byte(seed))
	if err != nil {
		panic(fmt.Sprintf("failed to generate key: %v", err))
	}
	return &ClassicIdentity{k: k}
}

func (i *ClassicIdentity) Recipient() *tag.Recipient {
	uncompressed := i.k.PublicKey().Bytes()
	p, err := nistec.NewP256Point().SetBytes(uncompressed)
	if err != nil {
		panic(fmt.Sprintf("failed to parse public key: %v", err))
	}
	r, err := tag.NewClassicRecipient(p.BytesCompressed()) //lint:ignore SA1019 intentional
	if err != nil {
		panic(fmt.Sprintf("failed to create recipient: %v", err))
	}
	return r
}

func (i *ClassicIdentity) Unwrap(ss []*age.Stanza) ([]byte, error) {
	for _, s := range ss {
		var computeTag func(enc []byte) ([]byte, error)
		switch s.Type {
		case "p256tagv2":
			computeTag = i.Recipient().TagV2
		case "p256tag":
			computeTag = i.Recipient().Tag
		default:
			continue
		}
		if len(s.Args) != 2 {
			return nil, fmt.Errorf("malformed stanza")
		}
		tagArg, err := format.DecodeString(s.Args[0])
		if err != nil {
			return nil, fmt.Errorf("malformed tag: %v", err)
		}
		if len(tagArg) != 4 {
			return nil, fmt.Errorf("invalid tag length: %d", len(tagArg))
		}
		enc, err := format.DecodeString(s.Args[1])
		if err != nil {
			return nil, fmt.Errorf("malformed encapsulated key: %v", err)
		}
		if len(enc) != 65 {
			return nil, fmt.Errorf("invalid encapsulated key length: %d", len(enc))
		}
		if len(s.Body) != 32 {
			return nil, fmt.Errorf("invalid encrypted file key length: %d", len(s.Body))
		}

		expTag, err := computeTag(enc)
		if err != nil {
			return nil, fmt.Errorf("failed to compute tag: %v", err)
		}
		if subtle.ConstantTimeCompare(tagArg, expTag[:4]) != 1 {
			continue
		}

		r, err := hpke.NewRecipient(enc, i.k, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/"+s.Type))
		if err != nil {
			return nil, fmt.Errorf("failed to unwrap file key: %v", err)
		}
		fileKey, err := r.Open(nil, s.Body)
		if err != nil {
			// The tag is only a short hint, and might collide with the tag of a
			// different recipient.
			continue
		}
		return fileKey, nil
	}
	return nil, age.ErrIncorrectIdentity
}

type HybridIdentity struct {
	k hpke.PrivateKey
}

var _ age.Identity = &HybridIdentity{}

func NewHybridIdentity(seed string) *HybridIdentity {
	k, err := hpke.MLKEM768P256().DeriveKeyPair([]byte(seed))
	if err != nil {
		panic(fmt.Sprintf("failed to generate key: %v", err))
	}
	return &HybridIdentity{k: k}
}

func (i *HybridIdentity) Recipient() *tag.Recipient {
	r, err := tag.NewHybridRecipient(i.k.PublicKey().Bytes())
	if err != nil {
		panic(fmt.Sprintf("failed to create recipient: %v", err))
	}
	return r
}

func (i *HybridIdentity) Unwrap(ss []*age.Stanza) ([]byte, error) {
	for _, s := range ss {
		var computeTag func(enc []byte) ([]byte, error)
		switch s.Type {
		case "mlkem768p256tagv2":
			computeTag = i.Recipient().TagV2
		case "mlkem768p256tag":
			computeTag = i.Recipient().Tag
		default:
			continue
		}
		if len(s.Args) != 2 {
			return nil, fmt.Errorf("malformed stanza")
		}
		tagArg, err := format.DecodeString(s.Args[0])
		if err != nil {
			return nil, fmt.Errorf("malformed tag: %v", err)
		}
		if len(tagArg) != 4 {
			return nil, fmt.Errorf("invalid tag length: %d", len(tagArg))
		}
		enc, err := format.DecodeString(s.Args[1])
		if err != nil {
			return nil, fmt.Errorf("malformed encapsulated key: %v", err)
		}
		if len(enc) != 1153 {
			return nil, fmt.Errorf("invalid encapsulated key length: %d", len(enc))
		}
		if len(s.Body) != 32 {
			return nil, fmt.Errorf("invalid encrypted file key length: %d", len(s.Body))
		}

		expTag, err := computeTag(enc)
		if err != nil {
			return nil, fmt.Errorf("failed to compute tag: %v", err)
		}
		if subtle.ConstantTimeCompare(tagArg, expTag[:4]) != 1 {
			continue
		}

		r, err := hpke.NewRecipient(enc, i.k, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/"+s.Type))
		if err != nil {
			return nil, fmt.Errorf("failed to unwrap file key: %v", err)
		}
		fileKey, err := r.Open(nil, s.Body)
		if err != nil {
			// The tag is only a short hint, and might collide with the tag of a
			// different recipient.
			continue
		}
		return fileKey, nil
	}
	return nil, age.ErrIncorrectIdentity
}
