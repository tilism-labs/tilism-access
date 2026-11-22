//! The grammars of `names`, 1 table for each, with 1 negative row for each clause of the spec and the edge cases that
//! the spec names, and then the documents of the shared corpus, whose fields must satisfy the grammars that the Go
//! core holds them to.

mod common;

use std::fs;

use common::{SYNC, SYNC_LIMITS};
use tlmaccess_decode::canonical::{Field, Limits, Object, Value, read};
use tlmaccess_decode::grants::FIELDS as GRANTS;
use tlmaccess_decode::names::{
    NameFault, PinKind, RevocationScope, check_account_name, check_address, check_audience,
    check_cert_id, check_command, check_delegation_id, check_from_list, check_hash, check_hex16,
    check_host_name, check_line_command, check_line_from, check_not_reserved, check_pin,
    check_principal, check_printable_text, check_procedure, check_revocation_scope,
    check_server_name, check_service_url, check_sudo_command, check_target, check_tenant_uuid,
    check_unreserved_account_name, check_unreserved_delegation_id,
};
use tlmaccess_decode::policy::FIELDS as POLICY;

type Check = fn(&str) -> Result<(), NameFault>;

/// Runs `check` on each row: the input, and whether it is accepted. A refusal must be `fault`, and nothing else.
fn table(check: Check, fault: NameFault, rows: &[(&str, bool)]) {
    for (input, accepted) in rows {
        let want = if *accepted { Ok(()) } else { Err(fault) };
        assert_eq!(check(input), want, "{input:?}");
    }
}

/// [`table`] for rows that the test built.
fn table_of_strings(check: Check, fault: NameFault, rows: &[(String, bool)]) {
    let borrowed: Vec<(&str, bool)> = rows.iter().map(|(text, ok)| (text.as_str(), *ok)).collect();
    table(check, fault, &borrowed);
}

fn bytes(of: &str, count: usize) -> String {
    of.repeat(count)
}

#[test]
fn a_host_name_is_dot_separated_labels_of_at_most_64_bytes() {
    let name_64 = format!("{}.{}.aa", bytes("a", 31), bytes("a", 29));
    let name_65 = format!("{}.{}.aa", bytes("a", 31), bytes("a", 30));
    table(
        check_host_name,
        NameFault::HostName,
        &[
            ("s2.example.com", true),
            ("A-b.C1", true),
            (&bytes("a", 63), true),
            (&name_64, true),
            // The last label alone decides whether a resolver reads the name as an address.
            ("example.1a", true),
            ("0xa.example", true),
            ("", false),
            (".", false),
            ("..", false),
            ("-o", false),
            ("a-.b", false),
            ("a_b", false),
            (&bytes("a", 64), false),
            (&name_65, false),
            ("10.0.0.01", false),
            ("167772161", false),
            ("0x7f000001", false),
            ("0X0A000001", false),
        ],
    );
}

#[test]
fn a_server_name_is_a_host_name_with_no_upper_case_letter() {
    table(
        check_server_name,
        NameFault::ServerName,
        &[
            ("s2.example.com", true),
            ("example.1a", true),
            ("s2.Example.com", false),
            ("10.0.5", false),
        ],
    );
}

#[test]
fn an_account_name_is_1_to_32_bytes_that_start_with_a_lower_case_letter_or_an_underscore() {
    table(
        check_account_name,
        NameFault::AccountName,
        &[
            ("_deploy-1", true),
            ("_", true),
            (&bytes("a", 32), true),
            ("", false),
            ("1a", false),
            ("Ab", false),
            ("aB", false),
            ("a+b", false),
            (&bytes("a", 33), false),
        ],
    );
}

#[test]
fn a_delegation_id_is_an_account_name_that_is_not_routine_and_does_not_start_with_an_underscore() {
    table(
        check_delegation_id,
        NameFault::DelegationId,
        &[
            ("ops", true),
            ("routine2", true),
            ("routine", false),
            ("_ops", false),
            ("", false),
        ],
    );
}

#[test]
fn each_reserved_name_is_refused_and_root_is_not_reserved() {
    let mut rows: Vec<(&str, bool)> = [
        "toor",
        "tlmaccess-probe",
        "tilism-access",
        "_tilism-access",
        "sync",
        "shutdown",
        "halt",
        "operator",
    ]
    .into_iter()
    .map(|name| (name, false))
    .collect();
    rows.push(("root", true));
    table(check_not_reserved, NameFault::ReservedName, &rows);
}

#[test]
fn the_account_name_of_a_grants_document_is_a_name_that_is_not_reserved() {
    assert_eq!(check_unreserved_account_name("root"), Ok(()));
    assert_eq!(
        check_unreserved_account_name("1a"),
        Err(NameFault::AccountName)
    );
    assert_eq!(
        check_unreserved_account_name("toor"),
        Err(NameFault::ReservedName)
    );
}

#[test]
fn the_delegation_id_of_a_grants_document_is_a_delegation_id_that_is_not_reserved() {
    assert_eq!(check_unreserved_delegation_id("ops"), Ok(()));
    assert_eq!(
        check_unreserved_delegation_id("_ops"),
        Err(NameFault::DelegationId)
    );
    assert_eq!(
        check_unreserved_delegation_id("toor"),
        Err(NameFault::ReservedName)
    );
}

#[test]
fn printable_text_is_the_bytes_0x20_to_0x7e_and_may_be_empty() {
    table(
        check_printable_text,
        NameFault::PrintableText,
        &[
            ("", true),
            (" ~", true),
            ("a \"b\" \\", true),
            ("a\u{1f}", false),
            ("a\u{7f}", false),
            ("caf\u{e9}", false),
        ],
    );
}

#[test]
fn a_command_is_1_to_200_bytes_of_printable_text() {
    table(
        check_command,
        NameFault::Command,
        &[
            ("/usr/bin/journalctl -u  x", true),
            (&bytes("x", 200), true),
            ("", false),
            (&bytes("x", 201), false),
            ("/bin/\u{1}", false),
        ],
    );
}

#[test]
fn a_hash_is_sha256_and_exactly_64_lower_case_hexadecimal_digits() {
    let digits = bytes("a1", 32);
    let hash = |prefix: &str, digits: &str| format!("{prefix}{digits}");
    let cases = [
        (hash("sha256:", &digits), true),
        (hash("sha256:", &bytes("A1", 32)), false),
        (hash("sha256:", &bytes("g", 64)), false),
        (hash("sha256:", &bytes("a", 63)), false),
        (hash("sha256:", &bytes("a", 65)), false),
        (hash("sha512:", &digits), false),
        (String::new(), false),
    ];
    table_of_strings(check_hash, NameFault::Hash, &cases);
}

#[test]
fn a_16_byte_id_is_exactly_32_lower_case_hexadecimal_digits() {
    table_of_strings(
        check_hex16,
        NameFault::Hex16,
        &[
            (bytes("0f", 16), true),
            (bytes("0F", 16), false),
            (bytes("g", 32), false),
            (bytes("a", 31), false),
            (bytes("a", 33), false),
            (String::new(), false),
        ],
    );
}

#[test]
fn a_tenant_uuid_is_36_lower_case_hexadecimal_bytes_with_hyphens_at_8_13_18_and_23() {
    let uuid = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77";
    table(
        check_tenant_uuid,
        NameFault::TenantUuid,
        &[
            (uuid, true),
            // No byte of the version or the variant is checked.
            ("00000000-0000-0000-0000-000000000000", true),
            ("0B9C7A0E-5D41-4C1E-9A3B-2F6D8E1C4A77", false),
            ("0b9c7a0e5d41-4c1e-9a3b-2f6d8e1c4a770", false),
            ("0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a7", false),
            ("0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a777", false),
            ("0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a7g", false),
            ("0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a7-", false),
            ("0b9c7a0e_5d41-4c1e-9a3b-2f6d8e1c4a77", false),
            ("", false),
        ],
    );
}

#[test]
fn an_address_is_accepted_only_in_the_one_spelling_that_std_net_prints() {
    table(
        check_address,
        NameFault::Address,
        &[
            ("192.0.2.1", true),
            ("2001:db8::1", true),
            ("::", true),
            // 1 group of zeros is written out, and the first of the longest runs is compressed.
            ("2001:db8:0:1:1:1:1:1", true),
            ("1::2:0:0:3", true),
            ("", false),
            ("192.0.2.010", false),
            ("192.0.2.256", false),
            ("192.0.2.1 ", false),
            ("fe80::1%eth0", false),
            ("2001:DB8::1", false),
            ("2001:0db8::1", false),
            ("2001:db8:0:0:0:0:0:1", false),
            ("2001:db8:0::1", false),
            ("1:0:0:2::3:4", false),
            // The IPv4-mapped form, and the IPv4-compatible one, whose printer spelling differs.
            ("::ffff:192.0.2.1", false),
            ("::192.0.2.1", false),
        ],
    );
}

#[test]
fn a_from_list_is_1_to_200_bytes_of_addresses_and_prefixes_in_their_one_spelling() {
    // 19 items of 9 bytes and 1 of 10, with 19 commas, are 200 bytes. Making 2 items longer makes 201.
    let list = |long: usize| {
        let items: Vec<&str> = (0..20)
            .map(|i| if i < long { "192.0.2.50" } else { "192.0.2.5" })
            .collect();
        items.join(",")
    };
    let (list_200, list_201) = (list(1), list(2));
    assert_eq!((list_200.len(), list_201.len()), (200, 201));
    table(
        check_from_list,
        NameFault::FromList,
        &[
            ("192.0.2.4/31,198.51.100.7", true),
            ("0.0.0.0/0", true),
            ("2001:db8::/32", true),
            (&list_200, true),
            (&list_201, false),
            ("", false),
            ("192.0.2.5/33", false),
            ("192.0.2.5/32", false),
            ("192.0.2.5/24", false),
            ("192.0.2.0/024", false),
            ("192.0.2.0/", false),
            ("192.0.2.5,,192.0.2.6", false),
        ],
    );
}

#[test]
fn the_from_of_a_bounded_line_is_1_to_200_bytes_of_hexadecimal_digits_and_dots_colons_slashes_and_commas()
 {
    let (list_200, list_201) = ("1".repeat(200), "1".repeat(201));
    table(
        check_line_from,
        NameFault::LineFrom,
        &[
            ("192.0.2.0/24", true),
            ("FE80::/10,2001:DB8::1", true),
            ("1..2,,3", true),
            ("192.0.2.5/24", true),
            (&list_200, true),
            (&list_201, false),
            ("", false),
            ("192.0.2.5 ", false),
            ("g", false),
            ("192.0.2.5;", false),
            ("\"192.0.2.5\"", false),
            ("192.0.2.5\n", false),
            ("192.0.2.5\u{e9}", false),
        ],
    );
}

#[test]
fn a_target_is_1_to_253_bytes_that_never_start_with_a_hyphen() {
    table(
        check_target,
        NameFault::Target,
        &[
            ("aaraj@s1.example.test", true),
            ("u@[2001:db8::1]", true),
            ("u@h:22%eth0", true),
            ("_x", true),
            (&bytes("a", 253), true),
            ("", false),
            ("-n@s1.example.test", false),
            ("a,b", false),
            (&bytes("a", 254), false),
        ],
    );
}

#[test]
fn a_principal_is_a_local_part_and_a_lower_case_host_name_split_at_the_first_at_sign() {
    let local_41 = format!("{}@h", bytes("a", 41));
    let local_42 = format!("{}@h", bytes("a", 42));
    table(
        check_principal,
        NameFault::Principal,
        &[
            ("deploy@web1", true),
            ("a+b-c_d@x", true),
            ("_a@h", true),
            ("sync+x@h", true),
            ("ops@example.1a", true),
            (&local_41, true),
            (&local_42, false),
            ("deploy", false),
            ("@h", false),
            ("a@", false),
            ("1a@h", false),
            ("a.b@h", false),
            ("a@-o", false),
            ("toor@web1", false),
            ("a@Host.EXAMPLE", false),
            ("ops@10.0.5", false),
        ],
    );
}

#[test]
fn the_command_of_a_bounded_line_has_no_quote_or_backslash_and_is_never_empty() {
    table(
        check_line_command,
        NameFault::LineCommand,
        &[
            ("/usr/local/bin/deploy", true),
            ("it's", true),
            ("", false),
            ("a\"b", false),
            ("a\\b", false),
            ("a\nb", false),
        ],
    );
}

#[test]
fn a_certificate_id_is_1_to_128_printable_characters_with_no_space_and_no_hash_sign() {
    let longest = bytes("a", 128);
    let too_long = bytes("a", 129);
    table(
        check_cert_id,
        NameFault::CertId,
        &[
            ("agent-m", true),
            ("a\"b\\c", true),
            (&longest, true),
            ("", false),
            (&too_long, false),
            ("a b", false),
            ("a#b", false),
            ("a\tb", false),
            ("a\u{7f}", false),
            ("caf\u{e9}", false),
        ],
    );
}

#[test]
fn a_revocation_scope_is_tenant_or_server_and_a_lower_case_server_name() {
    let server = |name: &str| Some(RevocationScope::Server(name.to_owned()));
    let rows = [
        ("tenant", Some(RevocationScope::Tenant)),
        ("server:s2", server("s2")),
        ("server:s2.example.com", server("s2.example.com")),
        ("", None),
        ("Tenant", None),
        ("tenant ", None),
        ("server", None),
        ("server:", None),
        ("server:S2", None),
        ("server:-s2", None),
        ("server:tenant:s2", None),
    ];
    for (input, want) in rows {
        let want = want.ok_or(NameFault::RevocationScope);
        assert_eq!(check_revocation_scope(input), want, "{input:?}");
    }
}

/// Every character that sudo or a shell reads as syntax, written out here and not read from the source, so that a
/// change to the list shows as a difference.
const SUDO_REFUSED: &str = ",:=\\*?[]!(){}#$\"'`;&|<>";

#[test]
fn a_sudo_command_is_a_clean_absolute_path_and_literal_arguments() {
    // Each character from U+0000 to U+00FF in the middle of an argument, which is 1 clause for each syntax character
    // of the spec and 1 for the bytes that are not printable ASCII.
    let characters: Vec<(String, bool)> = (0..=255_u8)
        .map(|byte| {
            let character = char::from(byte);
            let accepted = (0x20..=0x7e).contains(&byte) && !SUDO_REFUSED.contains(character);
            (format!("/usr/bin/x a{character}b"), accepted)
        })
        .collect();
    table_of_strings(check_sudo_command, NameFault::SudoCommand, &characters);
    table(
        check_sudo_command,
        NameFault::SudoCommand,
        &[
            ("/usr/bin/systemctl restart caddy", true),
            ("/usr/local/bin/backup", true),
            ("/usr/bin/.hidden", true),
            ("ALL", false),
            ("/usr/../bin/id", false),
            ("/usr/./bin/id", false),
            ("/usr//bin/id", false),
            ("/", false),
            ("/usr/bin/", false),
            ("/usr/bin/id ", false),
            ("/usr/bin/id  -u", false),
        ],
    );
}

#[test]
fn a_service_url_is_an_origin_in_its_one_spelling() {
    let name_253 = format!("{0}.{0}.{0}.{1}", bytes("a", 63), bytes("a", 61));
    let name_254 = format!("{0}.{0}.{0}.{1}", bytes("a", 63), bytes("a", 62));
    assert_eq!((name_253.len(), name_254.len()), (253, 254));
    let url = |host: &str| format!("https://{host}");
    let long = [
        (url(&name_253), true),
        (url(&name_254), false),
        (url(&format!("{}.example.com", bytes("a", 64))), false),
    ];
    table_of_strings(check_service_url, NameFault::ServiceUrl, &long);
    table(
        check_service_url,
        NameFault::ServiceUrl,
        &[
            ("https://coordinator.example.test", true),
            ("https://coordinator.example.test:8443", true),
            ("https://example.1a", true),
            ("https://0xa.example", true),
            ("https://192.0.2.1", true),
            ("https://[2001:db8::1]:8443", true),
            ("", false),
            ("https://", false),
            ("http://a", false),
            // Anything that is not the origin.
            ("https://a/", false),
            ("https://a?x=1", false),
            ("https://a#f", false),
            ("https://u@a", false),
            ("https://a%41", false),
            // Names.
            ("https://Coordinator.example.test", false),
            ("https://coord.example.com.", false),
            ("https://a..b", false),
            ("https://a_b", false),
            // A name that a resolver may read as an IPv4 address in another notation.
            ("https://0x7f000001", false),
            ("https://127.1", false),
            // Addresses.
            ("https://[192.0.2.1]", false),
            ("https://2001:db8::1", false),
            ("https://[::1", false),
            ("https://[::1]x", false),
            // Ports.
            ("https://a:", false),
            ("https://a:443", false),
            ("https://a:08443", false),
            ("https://a:65536", false),
            ("https://a:+8443", false),
        ],
    );
}

#[test]
fn a_pin_is_a_hash_with_the_prefix_of_its_kind() {
    let digits = bytes("a1", 32);
    let pin = |prefix: &str, digits: &str| format!("{prefix}{digits}");
    let refused = [
        (pin("ca-sha256:", &bytes("a", 63)), false),
        (pin("sha512:", &digits), false),
        (String::new(), false),
    ];
    table_of_strings(|text| check_pin(text).map(drop), NameFault::Pin, &refused);
    assert_eq!(check_pin(&pin("sha256:", &digits)), Ok(PinKind::Leaf));
    assert_eq!(check_pin(&pin("ca-sha256:", &digits)), Ok(PinKind::Ca));
}

#[test]
fn an_audience_is_a_tenant_a_service_url_and_a_pin_of_at_most_224_bytes() {
    const TENANT: &str = "01234567-89ab-cdef-0123-456789abcdef";
    let pin = format!("sha256:{}", bytes("ab", 32));
    let ca_pin = format!("ca-sha256:{}", bytes("ab", 32));
    let host = |label: usize| format!("https://{}.{}.com", bytes("a", 50), bytes("a", label));
    let audience = |tenant: &str, url: &str, pin: &str| format!("{tenant} {url} {pin}");
    let (url_115, url_116) = (host(52), host(53));
    assert_eq!((url_115.len(), url_116.len()), (115, 116));
    let rows = [
        (audience(TENANT, "https://coord.example.org", &pin), true),
        (
            audience(TENANT, "https://[2001:db8::1]:8443", &ca_pin),
            true,
        ),
        (audience(TENANT, &url_115, &pin), true),
        (audience(TENANT, &url_116, &pin), false),
        (
            audience(&TENANT.to_uppercase(), "https://a.test", &pin),
            false,
        ),
        (audience(&TENANT[1..], "https://a.test", &pin), false),
        (
            audience(&TENANT.replace('-', "_"), "https://a.test", &pin),
            false,
        ),
        (
            audience(&TENANT.replace('0', "g"), "https://a.test", &pin),
            false,
        ),
        (audience(TENANT, "http://a.test", &pin), false),
        (audience(TENANT, "https://a.test/", &pin), false),
        (audience(TENANT, "https://a.test", "sha256:ab"), false),
        (format!("{TENANT} https://a.test"), false),
        (format!("{TENANT} https://a.test {pin} x"), false),
        (format!("{TENANT}  https://a.test {pin}"), false),
        (format!("{TENANT} https://a.test {pin} "), false),
        (String::new(), false),
    ];
    table_of_strings(
        |text| check_audience(text).map(drop),
        NameFault::Audience,
        &rows,
    );
    let written = audience(TENANT, "https://a.test:8443", &ca_pin);
    assert_eq!(
        check_audience(&written).map(|a| (a.tenant, a.service, a.pin)),
        Ok((TENANT, "https://a.test:8443", ca_pin.as_str()))
    );
}

#[test]
fn a_procedure_is_a_slash_a_dotted_service_a_slash_and_a_method_of_at_most_128_bytes() {
    let procedure = |method: usize| format!("/a.{}/{}", bytes("s", 62), bytes("m", method));
    let (procedure_128, procedure_129) = (procedure(62), procedure(63));
    assert_eq!((procedure_128.len(), procedure_129.len()), (128, 129));
    let rows = [
        ("/tilism.access.owner.v1.OwnerService/ListRecords", true),
        ("/a.b/C", true),
        ("/a./b", true),
        ("/a.b_c/d_e.f", true),
        (procedure_128.as_str(), true),
        (procedure_129.as_str(), false),
        ("", false),
        ("/", false),
        ("//", false),
        ("/a.b", false),
        ("/a.b/", false),
        ("//c", false),
        ("/ab/C", false),
        ("a.b/c", false),
        ("/a.b/c/d", false),
        ("/a.b/c-d", false),
        ("/a b/c", false),
        ("/a.b/c\n", false),
        ("/\u{e9}.b/c", false),
    ];
    table(check_procedure, NameFault::Procedure, &rows);
}

// The corpus: the documents of `testvectors/` that Go accepts, and the fields of the refused ones that a grammar
// refuses.

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testvectors");

fn document(family: &str, id: &str, limits: &Limits, fields: &'static [Field]) -> Object {
    let path = format!("{CORPUS}/{family}/msg/{id}.json");
    let bytes = fs::read(&path).unwrap_or_else(|err| panic!("{path}: {err}"));
    read(&bytes, limits, fields).unwrap_or_else(|err| panic!("{path}: {err}"))
}

/// The ids of the accepted cases of a family, which the files' names say.
fn accepted(family: &str) -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir(format!("{CORPUS}/{family}/msg"))
        .expect("a corpus directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a name")
        })
        .filter_map(|name| name.strip_suffix(".json").map(str::to_owned))
        .filter(|id| id.contains("accept"))
        .collect();
    ids.sort();
    ids
}

/// Holds the fields of 1 accepted document to their grammars, and counts what it held.
struct Walk<'a> {
    id: &'a str,
    held: usize,
}

impl Walk<'_> {
    fn holds(&mut self, field: &str, check: Check, text: &str) {
        if let Err(fault) = check(text) {
            panic!("{}: {field} {text:?}: {fault}", self.id);
        }
        self.held += 1;
    }

    /// An optional string that the document may leave out.
    fn holds_if_written(&mut self, field: &str, check: Check, text: &str) {
        if !text.is_empty() {
            self.holds(field, check, text);
        }
    }

    fn all(&mut self, field: &str, check: Check, list: &[Value]) {
        for value in list {
            self.holds(field, check, value.as_str().expect("a string"));
        }
    }

    /// The keys of a map, each held to `check`, and the objects of its values.
    fn keys<'o>(
        &mut self,
        field: &str,
        check: Check,
        map: &'o [(String, Value)],
    ) -> Vec<&'o Value> {
        map.iter()
            .map(|(key, value)| {
                self.holds(field, check, key);
                value
            })
            .collect()
    }

    /// A role of a policy or a grants document: the same body, with the sudo commands held to the grammar only where
    /// the document has them.
    fn role(&mut self, role: &Object, sudo: bool) {
        self.holds(
            "role account",
            check_account_name,
            role.string("account").unwrap(),
        );
        self.all("group", check_account_name, role.list("groups").unwrap());
        for run_as in self.keys(
            "run-as user",
            check_account_name,
            role.map("sudo_as").unwrap(),
        ) {
            if sudo {
                self.all("sudo_as", check_sudo_command, run_as.as_list().unwrap());
            }
        }
        if sudo {
            self.all("sudo", check_sudo_command, role.list("sudo").unwrap());
        }
    }
}

fn walk_policy(id: &str, doc: &Object) -> usize {
    let mut walk = Walk { id, held: 0 };
    walk.holds("tenant", check_tenant_uuid, doc.string("tenant").unwrap());
    walk.holds_if_written("previous", check_hash, doc.string("previous").unwrap());
    for host in walk.keys("host", check_server_name, doc.map("hosts").unwrap()) {
        let host = host.as_object().unwrap();
        walk.all("names", check_server_name, host.list("names").unwrap());
        walk.all("addrs", check_address, host.list("addrs").unwrap());
        walk.all("tags", check_server_name, host.list("tags").unwrap());
        walk.holds_if_written("target", check_target, host.string("target").unwrap());
        walk.holds_if_written(
            "root_account",
            check_account_name,
            host.string("root_account").unwrap(),
        );
        for role in walk.keys("role", check_account_name, host.map("roles").unwrap()) {
            walk.role(role.as_object().unwrap(), false);
        }
    }
    for role in walk.keys("role", check_account_name, doc.map("roles").unwrap()) {
        walk.role(role.as_object().unwrap(), false);
    }
    for agent in walk.keys("agent", check_account_name, doc.map("agents").unwrap()) {
        let from = agent.as_object().unwrap().string("from").unwrap();
        walk.holds_if_written("from", check_from_list, from);
    }
    for grant in doc.list("grants").unwrap() {
        let grant = grant.as_object().unwrap();
        walk.holds("grant as", check_account_name, grant.string("as").unwrap());
        walk.holds_if_written(
            "grant command",
            check_command,
            grant.string("command").unwrap(),
        );
        walk.all(
            "grant commands",
            check_command,
            grant.list("commands").unwrap(),
        );
    }
    for delegation in walk.keys(
        "delegation",
        check_delegation_id,
        doc.map("delegations").unwrap(),
    ) {
        let scope = delegation.as_object().unwrap().object("scope").unwrap();
        walk.all(
            "scope accounts",
            check_account_name,
            scope.list("accounts").unwrap(),
        );
        walk.all(
            "scope commands",
            check_command,
            scope.list("commands").unwrap(),
        );
    }
    if let Some(services) = doc.optional_object("services").unwrap() {
        for field in ["ca_url", "coordinator_url"] {
            walk.holds_if_written(field, check_service_url, services.string(field).unwrap());
        }
        for field in ["ca_pin", "coordinator_pin"] {
            let pin = services.string(field).unwrap();
            walk.holds_if_written(field, |text| check_pin(text).map(drop), pin);
        }
    }
    walk.held
}

fn walk_grants(id: &str, doc: &Object) -> usize {
    let mut walk = Walk { id, held: 0 };
    walk.holds("tenant", check_tenant_uuid, doc.string("tenant").unwrap());
    walk.holds("server", check_server_name, doc.string("server").unwrap());
    walk.holds_if_written("previous", check_hash, doc.string("previous").unwrap());
    for field in ["root_account", "break_glass_account"] {
        walk.holds_if_written(field, check_account_name, doc.string(field).unwrap());
    }
    for account in walk.keys("account", check_account_name, doc.map("accounts").unwrap()) {
        let account = account.as_object().unwrap();
        for field in ["admin_principals", "routine_principals"] {
            walk.all(field, check_principal, account.list(field).unwrap());
        }
        for principals in walk.keys(
            "delegated",
            check_delegation_id,
            account.map("delegated").unwrap(),
        ) {
            walk.all(
                "delegated principal",
                check_principal,
                principals.as_list().unwrap(),
            );
        }
        for line in account.list("bounded").unwrap() {
            let line = line.as_object().unwrap();
            walk.holds(
                "bounded principal",
                check_principal,
                line.string("principal").unwrap(),
            );
            walk.holds_if_written(
                "bounded command",
                check_line_command,
                line.string("command").unwrap(),
            );
            walk.holds_if_written(
                "bounded from",
                check_line_from,
                line.string("from").unwrap(),
            );
        }
    }
    for role in walk.keys("role", check_account_name, doc.map("roles").unwrap()) {
        walk.role(role.as_object().unwrap(), true);
    }
    for delegation in walk.keys(
        "delegation",
        check_delegation_id,
        doc.map("delegations").unwrap(),
    ) {
        let scope = delegation.as_object().unwrap().object("scope").unwrap();
        walk.all("scope hosts", check_host_name, scope.list("hosts").unwrap());
        walk.all(
            "scope accounts",
            check_account_name,
            scope.list("accounts").unwrap(),
        );
    }
    walk.held
}

#[test]
fn every_accepted_document_of_the_corpus_satisfies_the_grammars_of_its_fields() {
    let (mut policy, mut grants, mut sync) = (0, 0, 0);
    for id in accepted("policydoc") {
        let doc = document("policydoc", &id, &Limits::GRANTS, &POLICY);
        policy += walk_policy(&id, &doc);
    }
    for id in accepted("bundle") {
        if id.starts_with("grants-") {
            let doc = document("bundle", &id, &Limits::GRANTS, &GRANTS);
            grants += walk_grants(&id, &doc);
        } else if id == "sync-accept" {
            let doc = document("bundle", &id, &SYNC_LIMITS, &SYNC);
            let mut walk = Walk { id: &id, held: 0 };
            walk.holds("host", check_server_name, doc.string("host").unwrap());
            walk.holds("head_hash", check_hash, doc.string("head_hash").unwrap());
            walk.holds("records", check_hash, doc.string("records").unwrap());
            sync += walk.held;
        }
    }
    // The documents hold much more than these, and a walk that finds a handful has stopped reading.
    assert!(
        policy >= 60,
        "only {policy} policy fields were held to a grammar"
    );
    assert!(
        grants >= 60,
        "only {grants} grants fields were held to a grammar"
    );
    assert_eq!(sync, 3);
}

/// The host name rule applied to a field of a refused corpus document.
fn field_of(
    family: &str,
    id: &str,
    fields: &'static [Field],
    limits: &Limits,
    field: &str,
    check: Check,
) -> Result<(), NameFault> {
    check(document(family, id, limits, fields).string(field).unwrap())
}

#[test]
fn the_fields_that_the_corpus_refuses_for_a_name_or_a_hash_fail_their_grammar() {
    assert_eq!(
        field_of(
            "policydoc",
            "policy-refuse-bad-tenant",
            &POLICY,
            &Limits::GRANTS,
            "tenant",
            check_tenant_uuid
        ),
        Err(NameFault::TenantUuid)
    );
    assert_eq!(
        field_of(
            "bundle",
            "grants-refuse-bad-tenant",
            &GRANTS,
            &Limits::GRANTS,
            "tenant",
            check_tenant_uuid
        ),
        Err(NameFault::TenantUuid)
    );
    assert_eq!(
        field_of(
            "bundle",
            "sync-refuse-host-that-is-no-host-name",
            &SYNC,
            &SYNC_LIMITS,
            "host",
            check_server_name
        ),
        Err(NameFault::ServerName)
    );
    for (id, field) in [
        ("sync-refuse-head-hash-without-prefix", "head_hash"),
        ("sync-refuse-records-in-upper-case", "records"),
    ] {
        let sync = document("bundle", id, &SYNC_LIMITS, &SYNC);
        assert_eq!(
            check_hash(sync.string(field).unwrap()),
            Err(NameFault::Hash),
            "{id}"
        );
    }
}
