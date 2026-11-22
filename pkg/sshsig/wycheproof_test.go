package sshsig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

type wycheproofFile struct {
	TestGroups []struct {
		PublicKey struct {
			PK             string `json:"pk"`
			Uncompressed   string `json:"uncompressed"`
			Modulus        string `json:"modulus"`
			PublicExponent string `json:"publicExponent"`
		} `json:"publicKey"`
		SHA   string `json:"sha"`
		Tests []struct {
			TcID    int      `json:"tcId"`
			Comment string   `json:"comment"`
			Flags   []string `json:"flags"`
			Msg     string   `json:"msg"`
			Sig     string   `json:"sig"`
			Result  string   `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

type wycheproofCase struct {
	file string
	hash string
	key  func(t *testing.T, pk, uncompressed, modulus, exponent string) ssh.PublicKey
	sig  func(pk ssh.PublicKey, raw []byte) (sig *ssh.Signature, ok bool)
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ed25519Case() wycheproofCase {
	return wycheproofCase{
		file: "ed25519_test.json",
		hash: "",
		key: func(t *testing.T, pk, _, _, _ string) ssh.PublicKey {
			k, err := ssh.NewPublicKey(ed25519.PublicKey(unhex(t, pk)))
			if err != nil {
				t.Fatal(err)
			}
			return k
		},
		sig: func(_ ssh.PublicKey, raw []byte) (*ssh.Signature, bool) {
			return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: raw}, true
		},
	}
}

func ecdsaCase(file, hash string, curve elliptic.Curve, format string) wycheproofCase {
	size := (curve.Params().BitSize + 7) / 8
	return wycheproofCase{
		file: file,
		hash: hash,
		key: func(t *testing.T, _, uncompressed, _, _ string) ssh.PublicKey {
			k, err := ecdsa.ParseUncompressedPublicKey(curve, unhex(t, uncompressed))
			if err != nil {
				t.Fatal(err)
			}
			pk, err := ssh.NewPublicKey(k)
			if err != nil {
				t.Fatal(err)
			}
			return pk
		},
		sig: func(_ ssh.PublicKey, raw []byte) (*ssh.Signature, bool) {
			if len(raw) != 2*size {
				return nil, false
			}
			r, s := new(big.Int).SetBytes(raw[:size]), new(big.Int).SetBytes(raw[size:])
			return &ssh.Signature{Format: format, Blob: ssh.Marshal(struct{ R, S *big.Int }{r, s})}, true
		},
	}
}

func rsaCase(file, hash, format string) wycheproofCase {
	return wycheproofCase{
		file: file,
		hash: hash,
		key: func(t *testing.T, _, _, modulus, exponent string) ssh.PublicKey {
			n, ok1 := new(big.Int).SetString(modulus, 16)
			e, ok2 := new(big.Int).SetString(exponent, 16)
			if !ok1 || !ok2 || !e.IsInt64() {
				t.Fatalf("bad RSA key in %s", file)
			}
			pk, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: int(e.Int64())})
			if err != nil {
				t.Fatal(err)
			}
			return pk
		},
		sig: func(_ ssh.PublicKey, raw []byte) (*ssh.Signature, bool) {
			return &ssh.Signature{Format: format, Blob: raw}, true
		},
	}
}

func wycheproofCases() []wycheproofCase {
	cases := []wycheproofCase{
		ed25519Case(),
		ecdsaCase("ecdsa_secp256r1_sha256_p1363_test.json", "SHA-256", elliptic.P256(), ssh.KeyAlgoECDSA256),
		ecdsaCase("ecdsa_secp384r1_sha384_p1363_test.json", "SHA-384", elliptic.P384(), ssh.KeyAlgoECDSA384),
		ecdsaCase("ecdsa_secp521r1_sha512_p1363_test.json", "SHA-512", elliptic.P521(), ssh.KeyAlgoECDSA521),
	}
	for _, bits := range []string{"2048", "3072", "4096"} {
		cases = append(cases,
			rsaCase("rsa_signature_"+bits+"_sha256_test.json", "SHA-256", ssh.KeyAlgoRSASHA256),
			rsaCase("rsa_signature_"+bits+"_sha512_test.json", "SHA-512", ssh.KeyAlgoRSASHA512))
	}
	return cases
}

type wycheproofPin struct {
	sha256      string
	vectors     int
	unencodable int
}

func wycheproofPins() map[string]wycheproofPin {
	return map[string]wycheproofPin{
		"ed25519_test.json":                      {"ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3", 210, 0},
		"ecdsa_secp256r1_sha256_p1363_test.json": {"c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986", 262, 21},
		"ecdsa_secp384r1_sha384_p1363_test.json": {"e27344bf6daae75fa19663620883809f91c79fc4b4420eff9eae8036b34476be", 280, 19},
		"ecdsa_secp521r1_sha512_p1363_test.json": {"d294cbe0485dff0a2c53f6b363103ddb81c444e7e5ee44df56549ea92b873840", 318, 14},
		"rsa_signature_2048_sha256_test.json":    {"94a917b01ff50fb874cfc05bf29b4af44868d944a6558201cf18380da93fb393", 259, 0},
		"rsa_signature_2048_sha512_test.json":    {"16ea24b039905d054bdb6004f5fd179374e150b7b6d73a7ba654b6d00eab12ef", 259, 0},
		"rsa_signature_3072_sha256_test.json":    {"0f5f18cabfaad3e2792e82f7e9882f8999049b456714de924b8a5e202f61ca43", 259, 0},
		"rsa_signature_3072_sha512_test.json":    {"09aa3336fdb7be216180ce944ca7b2a052e1de38c210435c19506327d4a36ebd", 260, 0},
		"rsa_signature_4096_sha256_test.json":    {"957aca128e30bd02c8982f8ca482d6521d16683f4bbc3f193cdfd4c8f04bc667", 258, 0},
		"rsa_signature_4096_sha512_test.json":    {"9d6e67b1eb0d7040db411835238efd20e9302399a258bdff82de3f38e0f2855a", 259, 0},
	}
}

func TestWycheproofVectorsAreAcceptedOrRefusedAsTheirFilesSay(t *testing.T) {
	pins := wycheproofPins()
	if len(pins) != len(wycheproofCases()) {
		t.Fatalf("%d pins for %d cases", len(pins), len(wycheproofCases()))
	}
	for _, c := range wycheproofCases() {
		t.Run(c.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "wycheproof", c.file))
			if err != nil {
				t.Fatal(err)
			}
			pin, ok := pins[c.file]
			if !ok {
				t.Fatalf("no pin for %s", c.file)
			}
			if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != pin.sha256 {
				t.Fatalf("%s has SHA-256 %x, want %s: the vendored copy changed", c.file, got, pin.sha256)
			}
			var f wycheproofFile
			if err := json.Unmarshal(raw, &f); err != nil {
				t.Fatal(err)
			}
			var total, valid, invalid, acceptable, acceptableAccepted, unencodable int
			for _, g := range f.TestGroups {
				if g.SHA != c.hash {
					t.Fatalf("group hash %q, want %q: a vector for another hash would run under the wrong key type", g.SHA, c.hash)
				}
				pk := c.key(t, g.PublicKey.PK, g.PublicKey.Uncompressed, g.PublicKey.Modulus, g.PublicKey.PublicExponent)
				for _, v := range g.Tests {
					total++
					sig, ok := c.sig(pk, unhex(t, v.Sig))
					if !ok {
						if v.Result == "valid" {
							t.Errorf("tcId %d (%s): a valid vector has no SSH encoding", v.TcID, v.Comment)
						}
						unencodable++
						continue
					}
					err := verifySignature(pk, unhex(t, v.Msg), sig)
					switch v.Result {
					case "valid":
						valid++
						if err != nil {
							t.Errorf("tcId %d (%s): valid signature refused: %v", v.TcID, v.Comment, err)
						}
					case "invalid":
						invalid++
						if err == nil {
							t.Errorf("tcId %d (%s) %v: invalid signature accepted", v.TcID, v.Comment, v.Flags)
						}
					case "acceptable":
						acceptable++
						if err == nil {
							acceptableAccepted++
						}
					default:
						t.Fatalf("tcId %d: unknown result %q", v.TcID, v.Result)
					}
				}
			}
			if total != pin.vectors || unencodable != pin.unencodable {
				t.Errorf("ran %d vectors with %d unencodable, want %d and %d", total, unencodable, pin.vectors, pin.unencodable)
			}
			if valid == 0 || invalid == 0 || total-unencodable < 50 {
				t.Errorf("only %d of %d vectors ran (%d valid, %d invalid)", total-unencodable, total, valid, invalid)
			}
			t.Logf("%d vectors: %d valid accepted, %d invalid refused, %d acceptable (%d accepted), %d with no SSH encoding",
				total, valid, invalid, acceptable, acceptableAccepted, unencodable)
		})
	}
}
