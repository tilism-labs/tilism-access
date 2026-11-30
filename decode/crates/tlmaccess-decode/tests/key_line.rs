//! `KeyLine::parse`, driven with key lines built from the keys of `testvectors/keys/` and from the documents of the
//! bundle and policydoc families, through the public entry point only.

use std::collections::BTreeSet;
use std::fs;

mod common;

use common::unhex;
use tlmaccess_decode::{KeyFault, KeyIdentity, KeyLine, KeyType, SealKey};

// The builders are written apart from the parser on purpose: a change that makes both wrong in the same way is not a
// thing a shared helper could catch.

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0_u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for position in 0..4 {
            if position <= chunk.len() {
                out.push(char::from(
                    ALPHABET[((bits >> (18 - 6 * position)) & 63) as usize],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn decode(text: &str) -> Vec<u8> {
    let (mut out, mut accumulator, mut count) = (Vec::new(), 0_u32, 0_u32);
    for byte in text.bytes().filter(|byte| *byte != b'=') {
        let value = ALPHABET.iter().position(|c| *c == byte).expect("base64");
        accumulator = (accumulator << 6) | u32::try_from(value).expect("6 bits");
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from(accumulator >> count).expect("a byte"));
            accumulator &= (1 << count) - 1;
        }
    }
    out
}

/// A wire form: each field as a 4-byte length and its bytes.
fn blob(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(
            &u32::try_from(field.len())
                .expect("a short field")
                .to_be_bytes(),
        );
        out.extend_from_slice(field);
    }
    out
}

/// The fields of a wire form.
fn fields(blob: &[u8]) -> Vec<Vec<u8>> {
    let mut rest = blob;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let length = u32::from_be_bytes(rest[..4].try_into().expect("4 bytes")) as usize;
        out.push(rest[4..4 + length].to_vec());
        rest = &rest[4 + length..];
    }
    out
}

fn line(type_name: &str, blob: &[u8]) -> String {
    format!("{type_name} {}", encode(blob))
}

/// A key of `testvectors/keys/`: its type, its wire fields, and its line as `ssh-keygen` wrote it.
struct Corpus {
    type_name: String,
    fields: Vec<Vec<u8>>,
    text: String,
}

impl Corpus {
    fn read(name: &str) -> Self {
        let path = format!(
            "{}/../../../testvectors/keys/{name}.pub",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = fs::read_to_string(path).expect("a corpus key");
        let text = text.trim_end_matches('\n').to_owned();
        let mut words = text.split(' ');
        let type_name = words.next().expect("a type").to_owned();
        let fields = fields(&decode(words.next().expect("a key")));
        Self {
            type_name,
            fields,
            text,
        }
    }

    /// The key with its field `index` replaced, written under its own type.
    fn with_field(&self, index: usize, value: &[u8]) -> String {
        self.with_fields_under(&self.type_name, index, value)
    }

    fn with_fields_under(&self, type_name: &str, index: usize, value: &[u8]) -> String {
        let mut fields = self.fields.clone();
        fields[index] = value.to_vec();
        line(
            type_name,
            &blob(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>()),
        )
    }

    /// The ECDSA key with the coordinates `x` and `y` as its point.
    fn with_coordinates(&self, x: &[u8], y: &[u8]) -> String {
        self.with_field(2, &[&[0x04][..], x, y].concat())
    }

    /// The key with `extra` fields after its own.
    fn with_extra(&self, extra: &[&[u8]]) -> String {
        let mut fields: Vec<&[u8]> = self.fields.iter().map(Vec::as_slice).collect();
        fields.extend_from_slice(extra);
        line(&self.type_name, &blob(&fields))
    }

    /// The FIDO key on the same point, with the application string `application`.
    fn fido_twin(&self, application: &str) -> String {
        let (type_name, curve) = match self.type_name.as_str() {
            "ssh-ed25519" => ("sk-ssh-ed25519@openssh.com", None),
            "ecdsa-sha2-nistp256" => ("sk-ecdsa-sha2-nistp256@openssh.com", Some(&self.fields[1])),
            other => panic!("{other} has no FIDO twin"),
        };
        let mut fields: Vec<&[u8]> = vec![type_name.as_bytes()];
        fields.extend(curve.map(Vec::as_slice));
        fields.extend([
            self.fields.last().expect("a point").as_slice(),
            application.as_bytes(),
        ]);
        line(type_name, &blob(&fields))
    }
}

/// The prime of the field of a corpus curve, from its 32-bit words (FIPS 186-5, D.1.2).
fn prime(corpus_key: &str) -> Vec<u8> {
    const ONES: u32 = 0xffff_ffff;
    let words: Vec<u32> = match corpus_key {
        "ecdsa-p256" => vec![ONES, 1, 0, 0, 0, ONES, ONES, ONES],
        "ecdsa-p384" => [&[ONES; 7][..], &[0xffff_fffe, ONES, 0, 0, ONES]].concat(),
        "ecdsa-p521" => return [&[0x01][..], &[0xff; 65]].concat(),
        other => panic!("{other} has no prime"),
    };
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

/// `a + b` for 2 numbers of the same length, which must not carry out of the top byte.
fn add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut sum = vec![0; a.len()];
    let mut carry = 0_u16;
    for index in (0..a.len()).rev() {
        let digit = u16::from(a[index]) + u16::from(b[index]) + carry;
        sum[index] = u8::try_from(digit & 0xff).expect("a byte");
        carry = digit >> 8;
    }
    assert_eq!(carry, 0, "the sum does not fit in {} bytes", a.len());
    sum
}

/// Points of P-256 and P-384 with a tiny x, as the corpus key, x and y. The x is so far below `2^bits - p` that `x + p`
/// still fits the bytes of a coordinate, so writing it gives a second spelling of an on-curve point. The y is the root
/// the curve's equation gives for the x, with the `b` of the curve taken from the corpus key.
const TINY_X_POINTS: [(&str, u8, &str); 2] = [
    (
        "ecdsa-p256",
        5,
        "459243b9aa581806fe913bce99817ade11ca503c64d9a3c533415c083248fbcc",
    ),
    (
        "ecdsa-p384",
        2,
        "8cdeadbbd04911a3c1931e26df3fa6439dca9c7eb286fbd46fc319f0e2bb7802\
         32baf57825fc0c1912ada2fefe84024c",
    ),
];

/// The rows of the point table whose coordinate is not below the prime. Each curve has 1 row whose point is on the curve
/// once the coordinate is reduced, so that a decoder which reduced it, or masked it to the bits of the field, would keep
/// the key and give it a second spelling. On P-256 and P-384 that is a tiny x written as `x + p`. P-521 has 7 bits to
/// spare, so its row is the corpus x written as `x + 2^521`, which a mask to 521 bits turns back into x.
fn off_prime_rows() -> Vec<(String, String, KeyFault)> {
    let mut rows: Vec<(String, String, KeyFault)> = Vec::new();
    for (name, tiny_x, y) in TINY_X_POINTS {
        let mut x = vec![0; prime(name).len()];
        *x.last_mut().expect("a coordinate") = tiny_x;
        let written = add(&x, &prime(name));
        rows.push((
            format!("{name} with x = {tiny_x} written as x + p"),
            Corpus::read(name).with_coordinates(&written, &unhex(y).expect("lower-case hex")),
            KeyFault::EcdsaPoint,
        ));
    }
    for name in ["ecdsa-p256", "ecdsa-p384", "ecdsa-p521"] {
        let key = Corpus::read(name);
        let p = prime(name);
        let (x, y) = key.fields[2][1..].split_at(p.len());
        let mut texts = vec![
            ("x equal to the prime", key.with_coordinates(&p, y)),
            ("y equal to the prime", key.with_coordinates(x, &p)),
            (
                "x of all ones",
                key.with_coordinates(&vec![0xff; p.len()], y),
            ),
        ];
        if name == "ecdsa-p521" {
            let mut x_plus_2_521 = x.to_vec();
            x_plus_2_521[0] |= 0x02;
            texts.push((
                "x written as x + 2^521",
                key.with_coordinates(&x_plus_2_521, y),
            ));
            texts.push(("x written as x + p", key.with_coordinates(&add(x, &p), y)));
            texts.push(("y written as y + p", key.with_coordinates(x, &add(y, &p))));
        }
        rows.extend(
            texts
                .into_iter()
                .map(|(what, text)| (format!("{name} with {what}"), text, KeyFault::EcdsaPoint)),
        );
    }
    rows
}

/// A coordinate of a point that Wycheproof lists as off the curve.
#[derive(Clone, Copy)]
enum Coordinate {
    Zero,
    One,
    PrimeMinus1,
}

impl Coordinate {
    fn bytes(self, prime: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; prime.len()];
        match self {
            Self::Zero => {}
            Self::One => *bytes.last_mut().expect("a coordinate") = 1,
            Self::PrimeMinus1 => {
                bytes.copy_from_slice(prime);
                *bytes.last_mut().expect("a coordinate") = 0xfe;
            }
        }
        bytes
    }
}

/// An uncompressed point off its curve, as a corpus key's curve, the row's name and the point's bytes. The first 3 rows
/// of each curve are the test cases of Wycheproof's `testvectors_v1/ecdh_secp{256,384,521}r1_ecpoint_test.json` at
/// C2SP/wycheproof 65ca494 whose comment is "point is not on curve" and whose flag is `InvalidCurveAttack`, as the
/// `(x, y)` of the test id. Each coordinate is below the prime and the length and the prefix are right, so only the
/// equation of the curve refuses these points. The last row of each curve is the point at infinity, which SEC1 writes
/// as 1 zero byte.
fn off_curve_points() -> Vec<(&'static str, String, Vec<u8>)> {
    use Coordinate::{One, PrimeMinus1, Zero};
    let cases = [
        ("ecdsa-p256", "tcId 332", Zero, Zero),
        ("ecdsa-p256", "tcId 333", Zero, One),
        ("ecdsa-p256", "tcId 340", PrimeMinus1, Zero),
        ("ecdsa-p384", "tcId 773", Zero, Zero),
        ("ecdsa-p384", "tcId 774", Zero, One),
        ("ecdsa-p384", "tcId 781", PrimeMinus1, Zero),
        ("ecdsa-p521", "tcId 634", Zero, Zero),
        ("ecdsa-p521", "tcId 635", Zero, One),
        ("ecdsa-p521", "tcId 642", PrimeMinus1, Zero),
    ];
    let mut points: Vec<_> = cases
        .into_iter()
        .map(|(curve, id, x, y)| {
            let p = prime(curve);
            let point = [&[0x04][..], &x.bytes(&p), &y.bytes(&p)].concat();
            (curve, format!("{curve} Wycheproof {id}"), point)
        })
        .collect();
    points.push((
        "ecdsa-p256",
        "the point at infinity, as SEC1's 0x00".to_owned(),
        vec![0],
    ));
    points
}

/// The rows of the table of refusals for points that are off their curve, as the point of a key line.
fn off_curve_rows() -> Vec<(String, String, KeyFault)> {
    off_curve_points()
        .into_iter()
        .map(|(curve, name, point)| {
            let text = Corpus::read(curve).with_field(2, &point);
            (name, text, KeyFault::EcdsaPoint)
        })
        .collect()
}

/// `ssh-keygen -l` of each key of the corpus. The tests of the app's Swift `SSHFingerprint` hold it to the same text for
/// `ed25519` and `ecdsa-p256`.
const FINGERPRINTS: [(&str, &str); 6] = [
    (
        "ed25519",
        "SHA256:9TVAGAV8pMvfSP6GRl7nL1CiE/CFzAQmr3r3aMP5N1Q",
    ),
    (
        "ed25519-other",
        "SHA256:4b2cAwP0clQuXI7N55Mbj/gM25/u5l1swIa/MZC00hs",
    ),
    (
        "ecdsa-p256",
        "SHA256:aBjoQVgYpvDotFmrBMh2yYwfQItikhlVj1SWpUIaXrs",
    ),
    (
        "ecdsa-p384",
        "SHA256:+/EazwYsgzww+aM3eqXOWB0UqN1bRHirpLRmkPscrFE",
    ),
    (
        "ecdsa-p521",
        "SHA256:4077Vh/bbq2acHlbYRa/z9kXRGziul4cnom5vucJBTw",
    ),
    (
        "rsa-2048",
        "SHA256:0aUJdAZ7SOx1/rcyGjUbxwX31FIRbzC5PUGvcwnlVkQ",
    ),
];

#[test]
fn a_key_prints_the_fingerprint_that_ssh_keygen_prints() {
    for (name, want) in FINGERPRINTS {
        let key = Corpus::read(name);
        let parsed = KeyLine::parse(&key.text).expect("a corpus key parses");
        assert_eq!(parsed.fingerprint(), want, "{name}");
    }
}

/// The 7 types, a comment with a space in it, and the edges of the size rules: the line cap and the RSA modulus and
/// exponent bounds.
#[test]
fn lines_at_the_edge_of_every_rule_are_kept() {
    let ed = Corpus::read("ed25519");
    let rsa = Corpus::read("rsa-2048");
    let mut modulus_2048 = vec![0, 0x80];
    modulus_2048.extend([0x11; 255]);
    let mut lines: Vec<(&str, String, KeyType)> = vec![
        ("ed25519", ed.text.clone(), KeyType::Ed25519),
        (
            "a FIDO ed25519 key",
            ed.fido_twin("ssh:"),
            KeyType::SkEd25519,
        ),
        (
            "an ECDSA P-256 key",
            Corpus::read("ecdsa-p256").text,
            KeyType::EcdsaP256,
        ),
        (
            "an ECDSA P-384 key",
            Corpus::read("ecdsa-p384").text,
            KeyType::EcdsaP384,
        ),
        (
            "an ECDSA P-521 key",
            Corpus::read("ecdsa-p521").text,
            KeyType::EcdsaP521,
        ),
        (
            "a FIDO ECDSA key",
            Corpus::read("ecdsa-p256").fido_twin("ssh:"),
            KeyType::SkEcdsaP256,
        ),
        ("an RSA key", rsa.text.clone(), KeyType::Rsa),
        (
            "an RSA modulus of exactly 2,048 bits",
            rsa.with_field(2, &modulus_2048),
            KeyType::Rsa,
        ),
        ("an exponent of 3", rsa.with_field(1, &[3]), KeyType::Rsa),
        (
            "an exponent of 2^24 - 1",
            rsa.with_field(1, &[0, 0xff, 0xff, 0xff]),
            KeyType::Rsa,
        ),
        (
            "a comment with a space inside",
            format!("{} a b", ed.text),
            KeyType::Ed25519,
        ),
    ];
    let padding = 1024 - ed.text.len() - 1;
    lines.push((
        "a line of exactly 1,024 bytes",
        format!("{} {}", ed.text, "c".repeat(padding)),
        KeyType::Ed25519,
    ));
    let wrong: Vec<String> = lines
        .iter()
        .filter_map(|(name, text, want)| match KeyLine::parse(text) {
            Ok(key) if key.key_type() == *want => None,
            Ok(key) => Some(format!("{name}: read as {:?}", key.key_type())),
            Err(fault) => Some(format!("{name}: refused, {fault}")),
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_point_whose_x_is_not_below_the_order_minus_1_is_refused() {
    // The point of each curve with the largest x below the prime, which is x = p - k with the y given. Every prime ends
    // in 0xff, so p - k is the prime with a last byte of 0xff - k. The y is the larger root on P-521, so that its top
    // byte is not 0. Each prime is above its curve's order, so OpenSSH 10.2 and earlier refuse this x at load.
    for (name, corpus_key, _kind, k, y) in [
        (
            "an ECDSA P-256 point at x = p - 3",
            "ecdsa-p256",
            KeyType::EcdsaP256,
            3,
            "19719bebf6aea13f25c96dfd7c71f5225d4c8fc09eb5a0ab9f39e9178e55c121",
        ),
        (
            "an ECDSA P-384 point at x = p - 1",
            "ecdsa-p384",
            KeyType::EcdsaP384,
            1,
            "8cdeadbbd04911a3c1931e26df3fa6439dca9c7eb286fbd46fc319f0e2bb7802\
             32baf57825fc0c1912ada2fefe84024c",
        ),
        (
            "an ECDSA P-521 point at x = p - 1",
            "ecdsa-p521",
            KeyType::EcdsaP521,
            1,
            "0126dab0207ffb69534cc86f4efc3a116053ed7cd01ab939cddda4f08031c25ba8\
             b4e578649dc28dd05703cb2a03d578ce55296e56574474aab36a5fae2955afa530",
        ),
    ] {
        let mut x = prime(corpus_key);
        *x.last_mut().expect("a prime") = 0xff - k;
        let text =
            Corpus::read(corpus_key).with_coordinates(&x, &unhex(y).expect("lower-case hex"));
        assert_eq!(
            KeyLine::parse(&text).err(),
            Some(KeyFault::EcdsaCoordinate),
            "{name}"
        );
    }
}

#[test]
fn the_comment_and_the_wire_form_of_a_key_are_kept() {
    let ed = Corpus::read("ed25519");
    let key = KeyLine::parse(&ed.text).expect("a corpus key");
    assert_eq!(key.comment(), Some("testvectors-ed25519"));
    assert_eq!(key.wire(), blob(&[b"ssh-ed25519", &ed.fields[1]]));
    let bare = KeyLine::parse(
        ed.text
            .split(' ')
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
            .as_str(),
    )
    .expect("a key with no comment");
    assert_eq!(bare.comment(), None);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "1 table of every refusal, so that a plant shows every row it turns red"
)]
fn a_line_that_is_not_1_key_in_its_1_spelling_is_refused() {
    let ed = Corpus::read("ed25519");
    let p256 = Corpus::read("ecdsa-p256");
    let rsa = Corpus::read("rsa-2048");
    // The key with no comment, so that a space after it is the start of a comment and not a part of 1.
    let bare = line("ssh-ed25519", &blob(&[b"ssh-ed25519", &ed.fields[1]]));
    let point = p256.fields[2].clone();
    let p256_with_point = |point: &[u8]| p256.with_field(2, point);
    // A 2,040-bit and a 2,047-bit modulus, which have 255 and 256 bytes, and the first of them with its sign byte.
    let modulus_2040 = [&[0_u8, 0xd3][..], &[0x11; 254]].concat();
    let modulus_2047 = [&[0x7f_u8][..], &[0x11; 255]].concat();
    // The base64 of a key whose wire form is not a multiple of 3 bytes ends in padding, and its last character has bits
    // that the bytes do not use.
    let p256_base64 = p256.text.split(' ').nth(1).expect("the base64").to_owned();
    let body = p256_base64.trim_end_matches('=');
    let last = ALPHABET
        .iter()
        .position(|c| *c == body.as_bytes()[body.len() - 1])
        .expect("base64");
    let with_bits = format!(
        "{}{}{}",
        &body[..body.len() - 1],
        char::from(ALPHABET[last | 1]),
        &p256_base64[body.len()..]
    );
    assert_ne!(
        with_bits, p256_base64,
        "the plant needs a last character with a clear low bit"
    );
    let rows: Vec<(&str, String, KeyFault)> = vec![
        (
            "1 byte over the cap",
            format!("{} {}", ed.text, "c".repeat(1024 - ed.text.len())),
            KeyFault::TooLong,
        ),
        ("a tab", format!("{} a\tb", ed.text), KeyFault::Character),
        ("a quote", format!("{} a\"b", ed.text), KeyFault::Character),
        ("a comma", format!("{} a,b", ed.text), KeyFault::Character),
        (
            "a byte over 0x7e",
            format!("{} caf\u{e9}", ed.text),
            KeyFault::Character,
        ),
        (
            "a line break",
            format!("{}\n", ed.text),
            KeyFault::Character,
        ),
        (
            "a DEL byte",
            format!("{} a\u{7f}b", ed.text),
            KeyFault::Character,
        ),
        (
            "a leading space",
            format!(" {}", ed.text),
            KeyFault::Spelling,
        ),
        (
            "a trailing space after the key",
            format!("{bare} "),
            KeyFault::Spelling,
        ),
        (
            "2 spaces after the type",
            ed.text.replacen(' ', "  ", 1),
            KeyFault::Spelling,
        ),
        (
            "a comment that starts with a space",
            format!("{bare}  c"),
            KeyFault::Spelling,
        ),
        (
            "a comment that ends with a space",
            format!("{} c ", ed.text),
            KeyFault::Spelling,
        ),
        ("no space at all", "junk".to_owned(), KeyFault::Spelling),
        (
            "a type that is not a key line's",
            ed.text.replacen("ssh-ed25519", "ssh-dss", 1),
            KeyFault::UnknownType,
        ),
        (
            "a certificate",
            line(
                "ssh-ed25519-cert-v01@openssh.com",
                &blob(&[b"ssh-ed25519-cert-v01@openssh.com"]),
            ),
            KeyFault::UnknownType,
        ),
        (
            "base64 with the unused bits of its last character set",
            p256.text.replacen(&p256_base64, &with_bits, 1),
            KeyFault::Base64,
        ),
        (
            "base64 without its padding",
            p256.text
                .replacen(&p256_base64, p256_base64.trim_end_matches('='), 1),
            KeyFault::Base64,
        ),
        (
            "base64 with a character outside the alphabet",
            ed.text.replacen("AAAAC3Nz", "AAAAC3N!", 1),
            KeyFault::Base64,
        ),
        (
            "a key cut short",
            line("ssh-ed25519", &blob(&[b"ssh-ed25519"])),
            KeyFault::Truncated,
        ),
        (
            "a field that points past the end",
            line(
                "ssh-ed25519",
                &[&blob(&[b"ssh-ed25519"])[..], &[0, 0, 0, 33, 1]].concat(),
            ),
            KeyFault::Truncated,
        ),
        (
            "a FIDO key with no application",
            ed.with_fields_under(
                "sk-ssh-ed25519@openssh.com",
                0,
                b"sk-ssh-ed25519@openssh.com",
            ),
            KeyFault::Truncated,
        ),
        (
            "a key of another type inside",
            p256.with_fields_under("ecdsa-sha2-nistp384", 1, b"nistp384"),
            KeyFault::TypeMismatch,
        ),
        (
            "bytes after the key",
            ed.with_extra(&[b"x"]),
            KeyFault::TrailingBytes,
        ),
        (
            "bytes after a FIDO key's application",
            line(
                "sk-ssh-ed25519@openssh.com",
                &blob(&[b"sk-ssh-ed25519@openssh.com", &ed.fields[1], b"ssh:", b"x"]),
            ),
            KeyFault::TrailingBytes,
        ),
        (
            "an Ed25519 point of 31 bytes",
            ed.with_field(1, &[7; 31]),
            KeyFault::Ed25519Length,
        ),
        (
            "an ECDSA curve that is not the type's",
            p256.with_field(1, b"nistp384"),
            KeyFault::EcdsaCurve,
        ),
        (
            "an ECDSA point of the wrong length",
            p256_with_point(&point[..33]),
            KeyFault::EcdsaPoint,
        ),
        (
            "a compressed ECDSA point",
            p256_with_point(&[&[0x02][..], &point[1..33]].concat()),
            KeyFault::EcdsaPoint,
        ),
        (
            "an ECDSA point that does not start with 0x04",
            p256_with_point(&[&[0x05][..], &point[1..]].concat()),
            KeyFault::EcdsaPoint,
        ),
        (
            "a P-256 point on a P-384 key",
            Corpus::read("ecdsa-p384").with_field(2, &point),
            KeyFault::EcdsaPoint,
        ),
        (
            "an RSA exponent with a redundant zero",
            rsa.with_field(1, &[0, 3]),
            KeyFault::RsaNotMinimal,
        ),
        (
            "an RSA modulus with a redundant zero",
            rsa.with_field(2, &[&[0_u8][..], &rsa.fields[2]].concat()),
            KeyFault::RsaNotMinimal,
        ),
        (
            "a negative RSA modulus",
            rsa.with_field(2, &rsa.fields[2][1..]),
            KeyFault::RsaNegativeModulus,
        ),
        (
            "an RSA modulus of 2,040 bits",
            rsa.with_field(2, &modulus_2040),
            KeyFault::RsaModulusTooSmall,
        ),
        (
            "an RSA modulus of 2,047 bits",
            rsa.with_field(2, &modulus_2047),
            KeyFault::RsaModulusTooSmall,
        ),
        (
            "an RSA exponent of 1",
            rsa.with_field(1, &[1]),
            KeyFault::RsaExponent,
        ),
        (
            "an even RSA exponent",
            rsa.with_field(1, &[4]),
            KeyFault::RsaExponent,
        ),
        (
            "an RSA exponent of more than 24 bits",
            rsa.with_field(1, &[1, 0, 0, 1]),
            KeyFault::RsaExponent,
        ),
        (
            "a negative RSA exponent",
            rsa.with_field(1, &[0xff]),
            KeyFault::RsaExponent,
        ),
    ];
    let mut rows: Vec<(String, String, KeyFault)> = rows
        .into_iter()
        .map(|(name, text, want)| (name.to_owned(), text, want))
        .collect();
    rows.extend(off_prime_rows());
    rows.extend(off_curve_rows());
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|(name, text, want)| match KeyLine::parse(text) {
            Err(fault) if fault == *want => None,
            other => Some(format!(
                "{name}: want {want:?}, got {:?}",
                other.map(|key| key.key_type())
            )),
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A seal key is the point of a P-256 key line, so it is held to the same curve check as the key line, through the same
/// function. A point of another curve is refused as a seal key for its length, and is not a row here.
#[test]
fn a_seal_key_is_a_point_on_p256() {
    let corpus_point = &Corpus::read("ecdsa-p256").fields[2];
    let kept = SealKey::parse(&encode(corpus_point)).expect("the point of a corpus key");
    assert_eq!(kept.point(), corpus_point.as_slice());
    let wrong: Vec<String> = off_curve_points()
        .into_iter()
        .filter(|(curve, ..)| *curve == "ecdsa-p256")
        .filter_map(|(_, name, point)| match SealKey::parse(&encode(&point)) {
            Err(KeyFault::EcdsaPoint) => None,
            other => Some(format!("{name}: {:?}", other.map(|key| key.point().len()))),
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A key and its FIDO twin are 1 key, whatever the application string says, and nothing else is.
#[test]
fn a_key_and_its_fido_twin_have_1_identity() {
    let ed = Corpus::read("ed25519");
    let p256 = Corpus::read("ecdsa-p256");
    let rsa = Corpus::read("rsa-2048");
    let id =
        |text: &str| -> KeyIdentity { KeyLine::parse(text).expect("a key").identity().clone() };
    let same = [
        (
            "ed25519 and its twin",
            ed.text.as_str(),
            ed.fido_twin("ssh:"),
        ),
        (
            "ed25519 and a twin with another application",
            ed.text.as_str(),
            ed.fido_twin("ssh:other"),
        ),
        (
            "2 twins with other applications",
            &ed.fido_twin("ssh:a"),
            ed.fido_twin("ssh:b"),
        ),
        (
            "P-256 and its twin",
            p256.text.as_str(),
            p256.fido_twin("ssh:"),
        ),
        (
            "a key with and without a comment",
            rsa.text.as_str(),
            rsa.text.replace(" testvectors-rsa-2048", ""),
        ),
    ];
    let mut wrong: Vec<&str> = same
        .iter()
        .filter(|(_, a, b)| id(a) != id(b))
        .map(|(name, ..)| *name)
        .collect();
    let other = Corpus::read("ed25519-other");
    let different = [
        ("2 Ed25519 keys", ed.text.as_str(), other.text.clone()),
        (
            "an Ed25519 key and its twin on another point",
            ed.text.as_str(),
            other.fido_twin("ssh:"),
        ),
        (
            "an Ed25519 and a P-256 key",
            ed.text.as_str(),
            p256.text.clone(),
        ),
        (
            "P-256 and P-384",
            p256.text.as_str(),
            Corpus::read("ecdsa-p384").text,
        ),
        (
            "RSA and its own exponent changed",
            rsa.text.as_str(),
            rsa.with_field(1, &[5]),
        ),
    ];
    wrong.extend(
        different
            .iter()
            .filter(|(_, a, b)| id(a) == id(b))
            .map(|(name, ..)| *name),
    );
    assert!(wrong.is_empty(), "wrong identities: {wrong:#?}");
}

/// The key lines of the corpus's documents: every key of an accepted document parses, and each refused document has
/// the 1 line that the case is about.
#[test]
fn the_corpus_documents_hold_the_key_lines_the_cases_say() {
    let refused = [
        (
            "bundle",
            "grants-refuse-key-line-with-2-spaces",
            KeyFault::Spelling,
        ),
        (
            "bundle",
            "grants-refuse-key-line-with-a-leading-space",
            KeyFault::Spelling,
        ),
        (
            "bundle",
            "grants-refuse-key-line-with-a-trailing-space",
            KeyFault::Spelling,
        ),
        (
            "bundle",
            "grants-refuse-key-line-with-trailing-bits-in-the-base64",
            KeyFault::Base64,
        ),
        (
            "bundle",
            "grants-refuse-key-line-with-a-non-minimal-rsa-integer",
            KeyFault::RsaNotMinimal,
        ),
        (
            "bundle",
            "grants-refuse-key-line-with-a-negative-rsa-modulus",
            KeyFault::RsaNegativeModulus,
        ),
        (
            "bundle",
            "revoke-owner-refuse-key-that-is-not-a-key",
            KeyFault::Spelling,
        ),
    ];
    for (family, id, want) in refused {
        let failures: Vec<KeyFault> = candidates(&document(family, id))
            .iter()
            .filter_map(|text| KeyLine::parse(text).err())
            .collect();
        assert_eq!(failures, [want], "{id}");
    }

    let mut types = BTreeSet::new();
    let mut count = 0;
    for family in ["bundle", "policydoc"] {
        let dir = format!(
            "{}/../../../testvectors/{family}/msg",
            env!("CARGO_MANIFEST_DIR")
        );
        for entry in fs::read_dir(dir).expect("a corpus directory") {
            let name = entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name");
            let Some(id) = name
                .strip_suffix(".json")
                .filter(|id| id.contains("accept"))
            else {
                continue;
            };
            for text in key_lines(&document(family, id)) {
                let key =
                    KeyLine::parse(&text).unwrap_or_else(|fault| panic!("{id}: {text}: {fault}"));
                types.insert(key.key_type().name());
                count += 1;
            }
        }
    }
    assert!(
        count >= 20,
        "only {count} key lines found in the accepted documents"
    );
    for kept in [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-rsa",
    ] {
        assert!(
            types.contains(kept),
            "no {kept} key in an accepted document"
        );
    }
}

fn document(family: &str, id: &str) -> String {
    let path = format!(
        "{}/../../../testvectors/{family}/msg/{id}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    fs::read_to_string(path).expect("a corpus document")
}

/// The string literals of a canonical JSON document. A backslash and the character after it stay as written, which is
/// enough for the key lines, because none of them has one.
fn literals(json: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = json.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut text = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => {
                    text.push(c);
                    text.extend(chars.next());
                }
                _ => text.push(c),
            }
        }
        out.push(text);
    }
    out
}

/// What a refused case's document holds as a key: the strings that look like the base64 of a key, and the value of
/// a field named `key`.
fn candidates(json: &str) -> Vec<String> {
    let all = literals(json);
    all.iter()
        .enumerate()
        .filter(|(index, text)| text.contains("AAAA") || (*index > 0 && all[*index - 1] == "key"))
        .map(|(_, text)| text.clone())
        .collect()
}

/// The strings of an accepted document that start with 1 of the 7 key types and a space.
fn key_lines(json: &str) -> Vec<String> {
    let names = [
        "ssh-ed25519 ",
        "sk-ssh-ed25519@openssh.com ",
        "ecdsa-sha2-nistp256 ",
        "ecdsa-sha2-nistp384 ",
        "ecdsa-sha2-nistp521 ",
        "sk-ecdsa-sha2-nistp256@openssh.com ",
        "ssh-rsa ",
    ];
    literals(json)
        .into_iter()
        .filter(|text| names.iter().any(|name| text.starts_with(name)))
        .collect()
}
