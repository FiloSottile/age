// Copyright 2019 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agessh_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
)

func TestSSHRSAKeySize(t *testing.T) {
	for _, bits := range []int{2041, 2047, 2048} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		n.SetBit(n, 0, 1)
		pub, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
		if err != nil {
			t.Fatal(err)
		}
		_, err = agessh.NewRSARecipient(pub)
		if rejected, want := err != nil, bits < 2048; rejected != want {
			t.Errorf("%d-bit key: rejected = %v, want %v", bits, rejected, want)
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	id, err := agessh.NewRSAIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.Recipient().Wrap(make([]byte, 16)); err == nil {
		t.Error("RSAIdentity.Recipient accepted a 1024-bit key")
	}
}

func TestSSHRSARoundTrip(t *testing.T) {
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&pk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	r, err := agessh.NewRSARecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	i, err := agessh.NewRSAIdentity(pk)
	if err != nil {
		t.Fatal(err)
	}

	// TODO: replace this with (and go-diff) with go-cmp.
	if !reflect.DeepEqual(r, i.Recipient()) {
		t.Fatalf("i.Recipient is different from r")
	}

	fileKey := make([]byte, 16)
	if _, err := rand.Read(fileKey); err != nil {
		t.Fatal(err)
	}
	stanzas, err := r.Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}

	out, err := i.Unwrap(stanzas)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(fileKey, out) {
		t.Errorf("invalid output: %x, expected %x", out, fileKey)
	}
}

func TestSSHRSAFingerprintCollision(t *testing.T) {
	targetKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	targetIdentity, err := agessh.NewRSAIdentity(targetKey)
	if err != nil {
		t.Fatal(err)
	}

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := agessh.NewRSAIdentity(otherKey)
	if err != nil {
		t.Fatal(err)
	}

	fileKey := make([]byte, 16)
	if _, err := rand.Read(fileKey); err != nil {
		t.Fatal(err)
	}
	stanzas, err := targetIdentity.Recipient().Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	collision, err := otherIdentity.Recipient().Wrap(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	collision[0].Args[0] = stanzas[0].Args[0]

	out, err := targetIdentity.Unwrap(append(collision, stanzas...))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fileKey, out) {
		t.Errorf("invalid output: %x, expected %x", out, fileKey)
	}
}

func TestSSHEd25519RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPubKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	r, err := agessh.NewEd25519Recipient(sshPubKey)
	if err != nil {
		t.Fatal(err)
	}
	i, err := agessh.NewEd25519Identity(priv)
	if err != nil {
		t.Fatal(err)
	}

	// TODO: replace this with (and go-diff) with go-cmp.
	if !reflect.DeepEqual(r, i.Recipient()) {
		t.Fatalf("i.Recipient is different from r")
	}

	fileKey := make([]byte, 16)
	if _, err := rand.Read(fileKey); err != nil {
		t.Fatal(err)
	}
	stanzas, err := r.Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}

	out, err := i.Unwrap(stanzas)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(fileKey, out) {
		t.Errorf("invalid output: %x, expected %x", out, fileKey)
	}
}

func TestRecipientString(t *testing.T) {
	keys := []string{
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9M6l1uZc31FGYMXa",
		"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDULTit0KUehbigbhsQaZo2oXLgMug8nTfnzDhcf5cEzdOJZyF6i5aRQbqbXIOYeTS3Shpp/iE6d60qi93JBBfveAZqr76tK7lVK8fstvAAGgbo9L9Ru5nhWX0HTlZUOodUT2E0rgAeoFzfvcZTaajzPmikrESmuaJLcdJ3crbCIyovkTxc85KbSn+Ky5grntdVR7GXve0HuIgwuSXGNyO0/hEQyhCEco4w53LZDXl3Dlxgb52u0QCsFFiQJmZ3RWnbCz2mNjM9Vo5KRt2pJ4u74lVsfXCvAqG4GsDd5WXCNRNaQ7gUdw1eSnvvcy3hxeEqLNN9tHaFCjEuyPfXfTVd3t0SlXreyoNbV75rYvZ2F6aLxyMMys+5bpnX0tu2LSq4Bvj5xIsBokjgEd3UXyj1eErsQdUJ0gghAMpXOjVbISwPAGMvUsH2unGbjvfaxnK57S7KAXOYznjhBf5ayIleAc+4LVD/KeMtGbpkyXXozC9jwH9cZBbGU4BtElAbzh8=",
	}
	for _, key := range keys {
		// The comment and the surrounding whitespace are not part of the key.
		r, err := agessh.ParseRecipient(key + " comment\n")
		if err != nil {
			t.Fatal(err)
		}
		s, ok := r.(fmt.Stringer)
		if !ok {
			t.Fatalf("%T is not a fmt.Stringer", r)
		}
		if got := s.String(); got != key {
			t.Errorf("String() = %q, want %q", got, key)
		}
		r2, err := agessh.ParseRecipient(s.String())
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r, r2) {
			t.Errorf("ParseRecipient(String()) is different from the original recipient")
		}
	}
}

func TestSSHEd25519FingerprintCollision(t *testing.T) {
	_, targetKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	targetIdentity, err := agessh.NewEd25519Identity(targetKey)
	if err != nil {
		t.Fatal(err)
	}

	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := agessh.NewEd25519Identity(otherKey)
	if err != nil {
		t.Fatal(err)
	}

	fileKey := make([]byte, 16)
	if _, err := rand.Read(fileKey); err != nil {
		t.Fatal(err)
	}
	stanzas, err := targetIdentity.Recipient().Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	collision, err := otherIdentity.Recipient().Wrap(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	collision[0].Args[0] = stanzas[0].Args[0]

	out, err := targetIdentity.Unwrap(append(collision, stanzas...))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fileKey, out) {
		t.Errorf("invalid output: %x, expected %x", out, fileKey)
	}
}

func TestEncryptedSSHIdentityMismatch(t *testing.T) {
	announcedPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	embeddedPub, embeddedPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	announcedKey, err := ssh.NewPublicKey(announcedPub)
	if err != nil {
		t.Fatal(err)
	}
	embeddedKey, err := ssh.NewPublicKey(embeddedPub)
	if err != nil {
		t.Fatal(err)
	}

	passphrase := []byte("passphrase")
	block, err := ssh.MarshalPrivateKeyWithPassphrase(embeddedPriv, "", passphrase)
	if err != nil {
		t.Fatal(err)
	}
	prompts := 0
	i, err := agessh.NewEncryptedSSHIdentity(announcedKey, pem.EncodeToMemory(block), func() ([]byte, error) {
		prompts++
		return passphrase, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	announcedRecipient, err := agessh.NewEd25519Recipient(announcedKey)
	if err != nil {
		t.Fatal(err)
	}
	embeddedRecipient, err := agessh.NewEd25519Recipient(embeddedKey)
	if err != nil {
		t.Fatal(err)
	}
	fileKey := make([]byte, 16)
	if _, err := rand.Read(fileKey); err != nil {
		t.Fatal(err)
	}
	stanzas, err := announcedRecipient.Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	embeddedStanzas, err := embeddedRecipient.Wrap(fileKey)
	if err != nil {
		t.Fatal(err)
	}
	stanzas = append(stanzas, embeddedStanzas...)

	for attempt := 1; attempt <= 2; attempt++ {
		_, err := i.Unwrap(stanzas)
		if err == nil || err.Error() != "mismatched private and public SSH key" {
			t.Fatalf("attempt %d: unexpected error: %v", attempt, err)
		}
		if prompts != attempt {
			t.Fatalf("attempt %d: passphrase callback invoked %d times", attempt, prompts)
		}
	}
}
