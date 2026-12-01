// Copyright 2025 The age Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tag_test

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/internal/format"
	"filippo.io/age/tag"
	"filippo.io/age/tag/internal/tagtest"
	"filippo.io/hpke"
	"filippo.io/nistec"
)

func TestClassicRoundTrip(t *testing.T) {
	i := tagtest.NewClassicIdentity("test")
	r := i.Recipient()

	if r.Hybrid() {
		t.Error("classic recipient incorrectly reports as hybrid")
	}

	r1, err := tag.ParseRecipient(r.String())
	if err != nil {
		t.Fatal(err)
	}
	if r1.String() != r.String() {
		t.Errorf("recipient did not round-trip through parsing: got %q, want %q", r1.String(), r.String())
	}
	if r1.Hybrid() {
		t.Error("parsed classic recipient incorrectly reports as hybrid")
	}

	plaintext := []byte("hello world")

	encrypted := &bytes.Buffer{}
	w, err := age.Encrypt(encrypted, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	decrypted, err := age.Decrypt(encrypted, i)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(decrypted)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(plaintext, out) {
		t.Errorf("invalid output: %q, expected %q", out, plaintext)
	}
}

func TestParseHybridRecipient(t *testing.T) {
	hybrid := tagtest.NewHybridIdentity("test").Recipient()
	r, err := tag.ParseHybridRecipient(hybrid.String())
	if err != nil {
		t.Fatal(err)
	}
	if r.String() != hybrid.String() {
		t.Errorf("recipient did not round-trip through parsing: got %q, want %q", r.String(), hybrid.String())
	}

	classic := tagtest.NewClassicIdentity("test").Recipient()
	if _, err := tag.ParseHybridRecipient(classic.String()); err == nil {
		t.Error("expected an error for a classic recipient, got nil")
	}
	if _, err := tag.ParseHybridRecipient("age1tagpq1invalid"); err == nil {
		t.Error("expected an error for an invalid recipient, got nil")
	}
}

func TestHybridRoundTrip(t *testing.T) {
	i := tagtest.NewHybridIdentity("test")
	r := i.Recipient()

	if !r.Hybrid() {
		t.Error("hybrid recipient incorrectly reports as classic")
	}

	r1, err := tag.ParseRecipient(r.String())
	if err != nil {
		t.Fatal(err)
	}
	if r1.String() != r.String() {
		t.Errorf("recipient did not round-trip through parsing: got %q, want %q", r1.String(), r.String())
	}
	if !r1.Hybrid() {
		t.Error("parsed hybrid recipient incorrectly reports as classic")
	}

	plaintext := []byte("hello world")

	encrypted := &bytes.Buffer{}
	w, err := age.Encrypt(encrypted, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	decrypted, err := age.Decrypt(encrypted, i)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(decrypted)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(plaintext, out) {
		t.Errorf("invalid output: %q, expected %q", out, plaintext)
	}
}

func TestTagCollision(t *testing.T) {
	tests := []struct {
		name      string
		identity  age.Identity
		recipient *tag.Recipient
		other     *tag.Recipient
	}{
		{
			name:      "classic",
			identity:  tagtest.NewClassicIdentity("target"),
			recipient: tagtest.NewClassicIdentity("target").Recipient(),
			other:     tagtest.NewClassicIdentity("other").Recipient(),
		},
		{
			name:      "hybrid",
			identity:  tagtest.NewHybridIdentity("target"),
			recipient: tagtest.NewHybridIdentity("target").Recipient(),
			other:     tagtest.NewHybridIdentity("other").Recipient(),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fileKey := bytes.Repeat([]byte{1}, 16)
			stanzas, err := test.recipient.Wrap(fileKey)
			if err != nil {
				t.Fatal(err)
			}
			unrelated, err := test.other.Wrap(make([]byte, 16))
			if err != nil {
				t.Fatal(err)
			}

			collision := &age.Stanza{
				Type: unrelated[0].Type,
				Args: append([]string(nil), unrelated[0].Args...),
				Body: append([]byte(nil), unrelated[0].Body...),
			}
			enc, err := format.DecodeString(collision.Args[1])
			if err != nil {
				t.Fatal(err)
			}
			collisionTag, err := test.recipient.TagV2(enc)
			if err != nil {
				t.Fatal(err)
			}
			collision.Args[0] = format.EncodeToString(collisionTag)

			allStanzas := append(unrelated, collision)
			allStanzas = append(allStanzas, stanzas...)
			out, err := test.identity.Unwrap(allStanzas)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(fileKey, out) {
				t.Errorf("invalid output: %x, expected %x", out, fileKey)
			}
		})
	}
}

func TestTagHybridMixingRestrictions(t *testing.T) {
	x25519, err := age.GenerateX25519Identity() //lint:ignore SA1019 intentional
	if err != nil {
		t.Fatal(err)
	}
	tagHybrid := tagtest.NewHybridIdentity("test").Recipient()

	// Hybrid tag recipients can be used together with hybrid recipients.
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.Encrypt(io.Discard, tagHybrid, hybrid.Recipient()); err != nil {
		t.Errorf("expected hybrid tag + hybrid to work, got %v", err)
	}

	// Hybrid tag and X25519 recipients cannot be mixed.
	if _, err := age.Encrypt(io.Discard, tagHybrid, x25519.Recipient()); err == nil {
		t.Error("expected hybrid tag mixed with X25519 to fail")
	}
	if _, err := age.Encrypt(io.Discard, x25519.Recipient(), tagHybrid); err == nil {
		t.Error("expected X25519 mixed with hybrid tag to fail")
	}

	// Classic tag and X25519 recipients can be mixed (both are non-PQ).
	tagClassic := tagtest.NewClassicIdentity("test").Recipient()
	if _, err := age.Encrypt(io.Discard, tagClassic, x25519.Recipient()); err != nil {
		t.Errorf("expected classic tag + X25519 to work, got %v", err)
	}
}

func TestTagVectors(t *testing.T) {
	for _, v := range tagVectors {
		t.Run(v.stanzaType, func(t *testing.T) {
			r, err := tag.ParseRecipient(v.recipient)
			if err != nil {
				t.Fatal(err)
			}
			enc, err := format.DecodeString(v.enc)
			if err != nil {
				t.Fatal(err)
			}
			got, err := r.TagV2(enc)
			if err != nil {
				t.Fatal(err)
			}
			if format.EncodeToString(got) != v.tag {
				t.Errorf("got tag %q, want %q", format.EncodeToString(got), v.tag)
			}
			legacy, err := r.Tag(enc)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(got, legacy) {
				t.Error("legacy and v2 tags match")
			}
			if _, err := r.TagV2(enc[1:]); err == nil {
				t.Error("expected error for short encapsulated key")
			}
		})
	}
}

// wrapLegacy produces a legacy p256tag or mlkem768p256tag stanza, which
// [tag.Recipient] doesn't produce.
func wrapLegacy(t *testing.T, r *tag.Recipient, fileKey []byte) *age.Stanza {
	t.Helper()
	stanzaType := "p256tag"
	var pk hpke.PublicKey
	if r.Hybrid() {
		stanzaType = "mlkem768p256tag"
		k, err := hpke.MLKEM768P256().NewPublicKey(r.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		pk = k
	} else {
		p, err := nistec.NewP256Point().SetBytes(r.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		k, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(p.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		pk = k
	}
	info := []byte("age-encryption.org/" + stanzaType)
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := s.Seal(nil, fileKey)
	if err != nil {
		t.Fatal(err)
	}
	tagArg, err := r.Tag(enc)
	if err != nil {
		t.Fatal(err)
	}
	return &age.Stanza{
		Type: stanzaType,
		Args: []string{format.EncodeToString(tagArg), format.EncodeToString(enc)},
		Body: ct,
	}
}

func TestStanzaTypes(t *testing.T) {
	wrap := func(t *testing.T, r *tag.Recipient, fileKey []byte) *age.Stanza {
		t.Helper()
		stanzas, err := r.Wrap(fileKey)
		if err != nil {
			t.Fatal(err)
		}
		if len(stanzas) != 1 {
			t.Fatalf("got %d stanzas, want 1", len(stanzas))
		}
		return stanzas[0]
	}
	classic, hybrid := tagtest.NewClassicIdentity("test"), tagtest.NewHybridIdentity("test")
	tests := []struct {
		stanzaType string
		wrap       func(t *testing.T, r *tag.Recipient, fileKey []byte) *age.Stanza
		identity   age.Identity
		recipient  *tag.Recipient
	}{
		{"p256tagv2", wrap, classic, classic.Recipient()},
		{"p256tag", wrapLegacy, classic, classic.Recipient()},
		{"mlkem768p256tagv2", wrap, hybrid, hybrid.Recipient()},
		{"mlkem768p256tag", wrapLegacy, hybrid, hybrid.Recipient()},
	}
	for _, test := range tests {
		t.Run(test.stanzaType, func(t *testing.T) {
			fileKey := bytes.Repeat([]byte{1}, 16)
			s := test.wrap(t, test.recipient, fileKey)
			if s.Type != test.stanzaType {
				t.Fatalf("got stanza type %q, want %q", s.Type, test.stanzaType)
			}
			out, err := test.identity.Unwrap([]*age.Stanza{s})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(fileKey, out) {
				t.Errorf("invalid output: %x, expected %x", out, fileKey)
			}

			// The tag is specific to the stanza type.
			otherTag := test.recipient.Tag
			if !strings.HasSuffix(test.stanzaType, "v2") {
				otherTag = test.recipient.TagV2
			}
			enc, err := format.DecodeString(s.Args[1])
			if err != nil {
				t.Fatal(err)
			}
			mismatched, err := otherTag(enc)
			if err != nil {
				t.Fatal(err)
			}
			s.Args[0] = format.EncodeToString(mismatched)
			if _, err := test.identity.Unwrap([]*age.Stanza{s}); !errors.Is(err, age.ErrIncorrectIdentity) {
				t.Errorf("expected ErrIncorrectIdentity for mismatched tag, got %v", err)
			}
		})
	}
}

// tagVectors are the example stanzas from c2sp.org/age.
var tagVectors = []struct {
	recipient, stanzaType, tag, enc string
}{
	{
		recipient:  "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e",
		stanzaType: "p256tagv2",
		tag:        "idJmVA",
		enc:        "BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo",
	},
	{
		recipient:  "age1tagpq1m3e4wvp6hzcrn9exhy0ae3xfx2sjymp594k3tg7j4dpmj922we65vtnmrt2pyallax8669zqkr2pmfchptr4n38kug2xmcmp3adk2lnjqu00x5kxz5pvhmrltvfh9wuq973pcx35cnq8syn9qd3tzpehgztl4xpzr3tpd67g8af9trnjpc05gh7wu536aq4qt2y8zhsm4tvrfpsfl36qs5fpzysnk3sp9w77qzeg49357xex40v4s2lvt620swyys7u8yxdcnu4rkkwxdmt55gsuc3h5c5swahnegjgqwc60hn085ec3sjztwm45l44y3j2at9t6v9zra4ek3kek6waecqm98yaxl37w0d2zra626nz63jdm5sg59w7lyptw83zm6fntd8d0x03a9z6h9prfgpygzar6zrxjcrt4cdctk2mhf95s4a6v4zklfd49xhpsaeujm57thx2x3e3hwzc86ftfhmq5mkxxz3d6r8ws24xj4qfn73eyezg2wy094e3why592pghz27ruq3vkyegrv80eftnw9wqzwgvnwyseaus0yt84fylzrpzp6x2fguxuqjmgudr8xd33qm30evdpxd3jvjg8qh4q60kyq80jgff369k7nrepdc38grd2dava520excqp0ey0x39khx8ry03yffcatgv84fsx5j49djpapedsy693zute5xv5g2ewzrlj5se7akvkc4g4vmzhputpq8eyj9wz5dz6qtn7g3cfpd95nahw4ytspan0feyye04dcylv24ege7zkaj004gjwcxqxfqu2quawa83sx452jqjn8t48czp0xspwgnmvjyhttzzy6nhq8xzkdwnvsfefkwva6asrqc93zjn4rly5gnlv93xy3uzmr39szvjnf63426qzyeyvguc4vdcquwgsxgq236afcpqz866ny4tn7ckc0umefj242rt5vtvwqzzrvfev2mpvqcufp9pqvefyv4ftyuhgausfzuaadsczeykmft5wv3frzgrcp9ztr93h478ke4t86spp2uhyjkj73mp9g92ddk2fpv7v3njzsqgwhq3789sqrgkskehn0zjscckhwftyq4vet7vrlx2hs5kd9cwnq6t0djffhh3zquh4j3p0yaj9z2rc9wykg0usqw7983rrgur9jg8rnnqypwcz2lyclnnc705fc5g3an93ps60q6mxqp85u0ewtxdjlqcks84yduft0a0g6e7naew3v9u2d08knarvajn8q3gq9pgxde3s7nx94lus48wwvw2xjm7k82tvylec2393jdsuvch2xpe77w8hpv9nvsxfsrs270njpmfvpmgyk2cffl9tjp3qqcc4dfkf5rme2dg0x7ew8g39www5smm705q5da4eqvnqwrkavtq6xje9ss38hnkglz4eddz8f5qruvqmq2ff9l22gwkv8h432rdkysy0grkul8e2fedvkyyapfxt760udcgu92m54wl9yavmj4ga3ph9r5n99cjrq6wj5v33x33fe5vkjvfwnnt40wuv2hyexc9f4ylyqv9ldqq9epd4yuv8vrsfx2qy2kqz08kqhnzspy6s0x8fa5c2xkg5y2q0rvz4vnk7rp0acg6eksc3t7cxnn8y7glkjsqja3p56uz6vvhcw55d3ysad0hvsqxpjnc7svenf2gc5xn5kyr0et2vvyruxlnpqcdpqh9pzplumy5yzjxftyzh9ujfw0jq7ee60zx2x23p0jzyh9dvmly8p9h9ysptlqu7kwnejd65dnr75a0np2fvke8xen38r57w6z3wz3mycjmmn267wwxndfh9jdps7uxtct2wwfgamkpa5ap8s96lhfjztpwcm6fguhphu38yunu2v4vz3syzrvgwtqpemkewzp766nyu6texxvjlaemnhyyqutkcy6a42vqfsz49rw5wr4gt70r4vdaasehqjg46fnyts4sthrxadfllha3avu49wsj2c4jx",
		stanzaType: "mlkem768p256tagv2",
		tag:        "RVVMmQ",
		enc:        "T8P8TIsrzv33AhLYDRLkb81oaz/KM1exF3emno9CNRrH60TLj3sy8opqJyodBbLNajiKhqUDMFdcZmgFhL3Al+AmewknecoZPBoApOXw5dFX5EfdRsJ7PHJPU85hwJmmmHeroEpHNJfntOohcYa/Ae1vOJ/8QMa2AapryzYsvvExZFba/sMJ6und3XRoVFuZpnKCBXR33N3cC8pGDc5FHvDk5v89fjbZxDmF3FAmd2yBqOu8bXlI7/EJRSax2osycNtR3uk+2Abs2+E9HtmWqa1X0rZL9UTvI4YYKITau41sN7fHJGUUfU5lgMPjD+RhRp+Ux04JTBUcGB1Nw15SewY8OgrY8PGymBb/uQsbL8glvbZ9Mcbqw8tKnnC+NoBXiRS6w4fe2YQvIyhbjRS8G63ZQtmsELldMvoXoWq11GOv4h/w1QYV+rTGEFF9CUjImw5dyndRUudR3w2MYXvZf1r61dpPrS0pFYm7jbTS80FIvquvRp7F4njHcYVywsmjGEYabGqffHhj+WSIF+6VzwvA1K6ckpDeQ72XYln6kJOKDnv3VdMorUBGppC8Swkdk+w76vsSjirKZyQDZIbcPweTbOBIu41H/sPApIIMW+vL+IuW3VoF6U9rxC8b9Rdm9ITssUNxJMzfhSeIIK5IDSBgyCnllKmEiDSUp7ofNgufwtT0d5NQekPOfjSLzifzMUs9knxDaLRHGVxklthIX9zpEXcKZbS3iojjTjSY6MSCqICr7H30lVojDQAoQ/DotCDcS82SCRzkXQNfSGYkfgt8aiU9ix5VFzo4sz1ixJAB/yLO08grgLgQEaa89C++u2ScnN1HpUCmx3ovPNkOyMd92E3WRROPUQKtmlmwm+KHwAnYaCD3G4OlP6HTRdNYA037hrRzkYIH+DKV5sqhbFf3ayVChOUVZ1Vjh5Amu+6uoLwr3uT01KYNAX0+iwz4kS4VmVplFH+NbH5fRXdphRaZiGkCCHsZcUZAXzasQDvsVL7xm423ktD/nGbn7Ja9nEf2GPRqy2Nj/I/tzKDaxqM8YRTtDY9/oQmNIn1tcHoO9yn0UMLkBDIoZZLSnnm3MTKxKAftjW1zXIdkPeTSM7UYhG9Tnobe04dSO3Y+cC09QVslhQJkmysSsKOU3Skd1ZhHV0Y4ETivjhm8YYYOhnHpYX0xWHsnVMkErNRLKjRCYd58p6rugnVApVOZ3KTc5smj0JhXcvJujp/nBefyg4RVDD+Vcb63ukigo7RFvkiAWFPEn/cWaOWdIVdkLOhjp6R84woF08jBSld7yGnuVJrdPQHcaDR/lKCE+jjRoMsHbRr7bohFZQOLgGD3uqbH0V42TfkBBTafy2T9zMtLHkc6KwYyXILVZQ7hybEbGRiimA0O4wcyvlL3lOT4X7g7/ODvqv5n6CVnuh/GFiEDZ40qp4sxOlkFJ4Q0ZpqItTkEv45v+pE22yEy8fSm9nFva6B5lpiSSbEB7QKfyyH7EbCwnmLTLk5X860JKat2Hb+PqrB3Yp+EqT7z46RHdm4Q+Q",
	},
}
