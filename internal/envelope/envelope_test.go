// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package envelope

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

// Fixed keys for the vectors: seeds are SHA-256 of a name, so anyone can
// recompute them.
func seed(name string) []byte {
	sum := sha256.Sum256([]byte("envelope-test-vector/" + name))
	return sum[:]
}

func edKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed("ed25519")) }

func mlKey(t testing.TB) *mldsa.PrivateKey {
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed("ml-dsa-65"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func esKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed("es256"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// es256Signer signs with raw r||s, as the list requires.
type es256Signer struct{ key *ecdsa.PrivateKey }

func (s es256Signer) Alg() string { return AlgES256 }
func (s es256Signer) Kid() string { return KidES256(&s.key.PublicKey) }
func (s es256Signer) Sign(m []byte) ([]byte, error) {
	sum := sha256.Sum256(m)
	r, ss, err := ecdsa.Sign(rand.Reader, s.key, sum[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	ss.FillBytes(out[32:])
	return out, nil
}

// detSigner makes the ML-DSA vector reproducible.
type detSigner struct{ MLDSA65Signer }

func (s detSigner) Sign(m []byte) ([]byte, error) { return s.Key.SignDeterministic(m, nil) }

func dualPin(t testing.TB) Pin {
	ed, ml := edKey(), mlKey(t)
	return Pin{Label: LabelCheckpointV2, Tree: TreeLedger, Keys: map[string]Key{
		KidEd25519(ed.Public().(ed25519.PublicKey)): {Alg: AlgEd25519, Ed25519: ed.Public().(ed25519.PublicKey)},
		KidMLDSA65(ml.PublicKey()):                  {Alg: AlgMLDSA65, MLDSA: ml.PublicKey()},
	}}
}

func dualSeal(t testing.TB, body string) *Envelope {
	env, err := Seal(LabelCheckpointV2, TreeLedger, []byte(body), Ed25519Signer{edKey()}, MLDSA65Signer{mlKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestDualOpens(t *testing.T) {
	body, err := Open(dualPin(t), dualSeal(t, `{"version":7}`))
	if err != nil || string(body) != `{"version":7}` {
		t.Fatalf("body %q, err %v", body, err)
	}
}

func TestRefusals(t *testing.T) {
	pin := dualPin(t)
	ed, ml := edKey(), mlKey(t)
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())

	cases := map[string]func() *Envelope{
		"ML-DSA half stripped": func() *Envelope {
			e := dualSeal(t, "b")
			e.Signatures = e.Signatures[:1]
			return e
		},
		"Ed25519 half stripped": func() *Envelope {
			e := dualSeal(t, "b")
			e.Signatures = e.Signatures[1:]
			return e
		},
		"extra signature by an unpinned key": func() *Envelope {
			e := dualSeal(t, "b")
			extra, _ := Seal(LabelCheckpointV2, TreeLedger, []byte("b"), MLDSA65Signer{other})
			e.Signatures = append(e.Signatures, extra.Signatures...)
			return e
		},
		"unpinned kid only": func() *Envelope {
			e, _ := Seal(LabelCheckpointV2, TreeLedger, []byte("b"), Ed25519Signer{ed}, MLDSA65Signer{other})
			return e
		},
		"same key twice": func() *Envelope {
			e := dualSeal(t, "b")
			e.Signatures = append(e.Signatures, e.Signatures[0])
			return e
		},
		"label taken from the envelope": func() *Envelope {
			e, _ := Seal(LabelBundleV2, TreeLedger, []byte("b"), Ed25519Signer{ed}, MLDSA65Signer{ml})
			return e
		},
		"tree taken from the envelope": func() *Envelope {
			e, _ := Seal(LabelCheckpointV2, "rfc9162", []byte("b"), Ed25519Signer{ed}, MLDSA65Signer{ml})
			return e
		},
		"body changed": func() *Envelope {
			e := dualSeal(t, "b")
			e.Body = base64.StdEncoding.EncodeToString([]byte("c"))
			return e
		},
		"alg relabelled": func() *Envelope {
			e := dualSeal(t, "b")
			e.Signatures[0].Alg = AlgES256
			return e
		},
		"signature over the body without the label": func() *Envelope {
			e := dualSeal(t, "b")
			e.Signatures[0].Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(ed, []byte("b")))
			return e
		},
		"body not base64": func() *Envelope {
			e := dualSeal(t, "b")
			e.Body = "!!"
			return e
		},
	}
	for name, mk := range cases {
		if _, err := Open(pin, mk()); err == nil {
			t.Errorf("%s: opened", name)
		}
	}

	// The pin, not the envelope, decides how many signatures are needed: a
	// single-key pin opens an envelope that a dual pin refuses.
	single := Pin{Label: pin.Label, Tree: pin.Tree, Keys: map[string]Key{
		KidEd25519(ed.Public().(ed25519.PublicKey)): pin.Keys[KidEd25519(ed.Public().(ed25519.PublicKey))],
	}}
	stripped := dualSeal(t, "b")
	stripped.Signatures = stripped.Signatures[:1]
	if _, err := Open(single, stripped); err != nil {
		t.Fatalf("single pin: %v", err)
	}
	// And a single-key pin refuses a second signature it does not know.
	if _, err := Open(single, dualSeal(t, "b")); err == nil {
		t.Fatal("single pin opened an envelope with an unpinned kid")
	}
}

func TestES256(t *testing.T) {
	k := esKey(t)
	pin := Pin{Label: "privasys-verifier-ledger-root-sig-v1", Tree: "rfc9162", Keys: map[string]Key{
		KidES256(&k.PublicKey): {Alg: AlgES256, ES256: &k.PublicKey},
	}}
	env, err := Seal(pin.Label, pin.Tree, []byte("note"), es256Signer{k})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(pin, env); err != nil {
		t.Fatal(err)
	}
	env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(make([]byte, 70))
	if _, err := Open(pin, env); err == nil {
		t.Fatal("a 70-byte ES256 signature opened")
	}
}

func TestKids(t *testing.T) {
	ml := mlKey(t)
	if len(ml.PublicKey().Bytes()) != 1952 {
		t.Fatalf("ML-DSA-65 public key is %d bytes", len(ml.PublicKey().Bytes()))
	}
	raw := sha256.Sum256(ml.PublicKey().Bytes())
	if KidMLDSA65(ml.PublicKey()) != hex.EncodeToString(raw[:]) {
		t.Fatal("ML-DSA kid is not the raw-key hash")
	}
	// The Ed25519 kid is the SPKI hash, not the raw-key hash 5.4.1 carries.
	ed := edKey().Public().(ed25519.PublicKey)
	rawEd := sha256.Sum256(ed)
	if KidEd25519(ed) == hex.EncodeToString(rawEd[:]) {
		t.Fatal("Ed25519 kid is the raw-key hash")
	}
	spki := append([]byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}, ed...)
	sum := sha256.Sum256(spki)
	if KidEd25519(ed) != hex.EncodeToString(sum[:]) {
		t.Fatal("Ed25519 kid is not SHA-256 of the SPKI DER")
	}
}

// vector is one published test vector.
type vector struct {
	Name     string   `json:"name"`
	Keys     []vecKey `json:"keys"`
	Envelope Envelope `json:"envelope"`
	Opens    bool     `json:"opens"`
}

type vecKey struct {
	Alg    string `json:"alg"`
	Kid    string `json:"kid"`
	Public string `json:"public_key"`
}

func vecKeys(t testing.TB, algs ...string) []vecKey {
	var out []vecKey
	for _, a := range algs {
		switch a {
		case AlgEd25519:
			pub := edKey().Public().(ed25519.PublicKey)
			out = append(out, vecKey{a, KidEd25519(pub), base64.StdEncoding.EncodeToString(pub)})
		case AlgMLDSA65:
			pub := mlKey(t).PublicKey()
			out = append(out, vecKey{a, KidMLDSA65(pub), base64.StdEncoding.EncodeToString(pub.Bytes())})
		case AlgES256:
			k := esKey(t)
			raw, _ := k.PublicKey.Bytes()
			out = append(out, vecKey{a, KidES256(&k.PublicKey), base64.StdEncoding.EncodeToString(raw)})
		}
	}
	return out
}

func makeVectors(t testing.TB) []vector {
	body := []byte(`{"instance":"monitor","root":"` + strings.Repeat("ab", 32) + `","version":42}`)
	dual, _ := Seal(LabelCheckpointV2, TreeLedger, body, Ed25519Signer{edKey()}, detSigner{MLDSA65Signer{mlKey(t)}})
	es, _ := Seal("privasys-verifier-ledger-root-sig-v1", "rfc9162", []byte("example.org/log\n1\nq80=\n"), es256Signer{esKey(t)})
	stripped := *dual
	stripped.Signatures = dual.Signatures[:1]
	return []vector{
		{Name: "ed25519 + ml-dsa-65, checkpoint v2", Keys: vecKeys(t, AlgEd25519, AlgMLDSA65), Envelope: *dual, Opens: true},
		{Name: "es256 alone, rfc9162 note", Keys: vecKeys(t, AlgES256), Envelope: *es, Opens: true},
		{Name: "ml-dsa-65 half stripped under a dual pin", Keys: vecKeys(t, AlgEd25519, AlgMLDSA65), Envelope: stripped, Opens: false},
	}
}

func pinOf(t *testing.T, v vector) Pin {
	p := Pin{Label: v.Envelope.Label, Tree: v.Envelope.Tree, Keys: map[string]Key{}}
	for _, k := range v.Keys {
		raw, err := base64.StdEncoding.DecodeString(k.Public)
		if err != nil {
			t.Fatal(err)
		}
		key := Key{Alg: k.Alg}
		switch k.Alg {
		case AlgEd25519:
			key.Ed25519 = raw
		case AlgMLDSA65:
			key.MLDSA, err = mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		case AlgES256:
			key.ES256, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		}
		if err != nil {
			t.Fatal(err)
		}
		p.Keys[k.Kid] = key
	}
	return p
}

// TestVectors checks the published vectors in testdata/vectors.json. The
// pin's label and tree are taken from each vector's envelope here only
// because the vector file names them; a real verifier fixes them first.
func TestVectors(t *testing.T) {
	const path = "testdata/vectors.json"
	if *update {
		raw, _ := json.MarshalIndent(makeVectors(t), "", "  ")
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vs {
		_, err := Open(pinOf(t, v), &v.Envelope)
		if (err == nil) != v.Opens {
			t.Errorf("%s: opens=%v, err %v", v.Name, v.Opens, err)
		}
	}
}
