//! Printable text and the commands of documents (policydoc.md and bundle.md, "Grammars").

use super::{NameFault, ok_if};
use crate::text::is_printable_ascii;

/// The longest command of a grant, a scope or an agent's request, in bytes.
const MAX_COMMAND: usize = 200;
/// The longest key ID of a certificate that a revocation names, in bytes.
const MAX_CERT_ID: usize = 128;
/// The characters that sudo or a shell reads as syntax or as a wildcard, and so no sudo command holds.
const SUDO_SYNTAX: &str = ",:=\\*?[]!(){}#$\"'`;&|<>";

/// Checks printable text: the bytes 0x20 to 0x7e only. It may be empty.
///
/// # Errors
///
/// [`NameFault::PrintableText`].
pub fn check_printable_text(text: &str) -> Result<(), NameFault> {
    ok_if(is_printable_ascii(text), NameFault::PrintableText)
}

/// Checks a command: 1 to 200 bytes of printable text. The grammars that sudoers and sshd need are applied where a
/// command is compiled into their files, not here.
///
/// # Errors
///
/// [`NameFault::Command`].
pub fn check_command(command: &str) -> Result<(), NameFault> {
    ok_if(
        (1..=MAX_COMMAND).contains(&command.len()) && is_printable_ascii(command),
        NameFault::Command,
    )
}

/// Checks the command that a bounded line forces: printable text with no `"` and no `\`, because sshd reads it inside
/// quotes. A line that forces none has no command, and the empty text is not that (bundle.md says that the command
/// may be empty only by being absent), so the empty text is refused.
///
/// # Errors
///
/// [`NameFault::LineCommand`].
pub fn check_line_command(command: &str) -> Result<(), NameFault> {
    ok_if(
        !command.is_empty() && is_printable_ascii(command) && !command.contains(['"', '\\']),
        NameFault::LineCommand,
    )
}

/// Checks the key ID of a certificate that a revocation names (revocation.md, "The revocation entry object"): 1 to 128
/// printable ASCII characters, none of them a space or `#`. A KRL's text form ends a line at `#` and trims the space
/// around an ID, so either would revoke another ID than the one named.
///
/// # Errors
///
/// [`NameFault::CertId`].
pub fn check_cert_id(id: &str) -> Result<(), NameFault> {
    ok_if(
        (1..=MAX_CERT_ID).contains(&id.len()) && is_printable_ascii(id) && !id.contains([' ', '#']),
        NameFault::CertId,
    )
}

/// Checks a sudo command: an absolute, clean path to a program, and literal arguments after it, separated by single
/// spaces. The program is the text before the first space. It is clean when no element of it is empty, `.` or `..`,
/// which also refuses `/` itself and a trailing `/`, the directory spec that sudo reads as every command under it.
/// The command is printable, holds none of the characters that sudo or a shell reads as syntax or as a wildcard
/// (bundle.md lists them), does not end in a space and has no 2 spaces in a row.
///
/// # Errors
///
/// [`NameFault::SudoCommand`].
pub fn check_sudo_command(command: &str) -> Result<(), NameFault> {
    let program = command
        .split_once(' ')
        .map_or(command, |(program, _)| program);
    let clean_path = program.strip_prefix('/').is_some_and(|path| {
        path.split('/')
            .all(|element| !matches!(element, "" | "." | ".."))
    });
    ok_if(
        clean_path
            && is_printable_ascii(command)
            && !command.contains(|c| SUDO_SYNTAX.contains(c))
            && !command.ends_with(' ')
            && !command.contains("  "),
        NameFault::SudoCommand,
    )
}
