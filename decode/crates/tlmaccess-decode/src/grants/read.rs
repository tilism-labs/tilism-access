//! Types a document that the canonical reader has read: copies each field of the object tables of bundle.md into the
//! typed document and parses its key lines and its host certificate. Every rule that reads the document is in `rules`
//! and the modules it lists, and this module refuses only what a typed value cannot hold.

use super::document::{Account, Agent, BoundedLine, Delegation, Doc, Scope};
use crate::canonical::Object;
use crate::document::{
    Fault, Typed, entries, key_lines, non_zero, objects, optional, optional_key, read_role,
    string_lists, strings,
};
use crate::host_cert::HostCert;

/// Types the grants object. The key lines and the host certificate are parsed here, so one that no key or certificate
/// can be made of is refused as the document is typed, before any rule runs.
pub(super) fn document(object: &Object) -> Typed<Doc> {
    Ok(Doc {
        tenant: object.string("tenant")?.to_owned(),
        server: object.string("server")?.to_owned(),
        version: object.uint("version")?,
        previous: optional(object.string("previous")?),
        expires: object.int("expires")?,
        confirm_by: Some(object.int("confirm_by")?).filter(|at| *at != 0),
        admin_keys: key_lines(object.list("admin_keys")?, "an admin key")?,
        admin_threshold: object.uint("admin_threshold")?,
        recovery_keys: key_lines(object.list("recovery_keys")?, "a recovery key")?,
        read_keys: key_lines(object.list("read_keys")?, "a read key")?,
        agents: entries(object.map("agents")?, agent)?,
        routine_ca: optional_key(object.string("routine_ca")?, "the routine CA key")?,
        routine_ca_operator: optional(object.string("routine_ca_operator")?),
        narrowing_key: optional_key(object.string("narrowing_key")?, "the narrowing key")?,
        sync_keys: key_lines(object.list("sync_keys")?, "a sync key")?,
        routine_sync_hours: non_zero(object.uint("routine_sync_hours")?),
        delegations: entries(object.map("delegations")?, delegation)?,
        accounts: entries(object.map("accounts")?, account)?,
        roles: entries(object.map("roles")?, read_role)?,
        root_account: optional(object.string("root_account")?),
        break_glass_account: optional(object.string("break_glass_account")?),
        break_glass: key_lines(object.list("break_glass")?, "a break-glass key")?,
        host_cert: host_cert(object.string("host_cert")?)?,
        host_cert_keep: object.boolean("host_cert_keep")?,
    })
}

/// The host certificate in `line`, which is `None` when the document leaves the field out.
fn host_cert(line: &str) -> Typed<Option<HostCert>> {
    (!line.is_empty())
        .then(|| HostCert::parse(line).map_err(|fault| Fault::key("the host certificate", fault)))
        .transpose()
}

fn agent(object: &Object) -> Typed<Agent> {
    Ok(Agent {
        keys: key_lines(object.list("keys")?, "an agent's key")?,
    })
}

fn account(object: &Object) -> Typed<Account> {
    Ok(Account {
        admin_principals: strings(object.list("admin_principals")?)?,
        routine_principals: strings(object.list("routine_principals")?)?,
        bounded: objects(object.list("bounded")?, bounded_line)?,
        delegated: string_lists(object.map("delegated")?)?,
    })
}

fn bounded_line(object: &Object) -> Typed<BoundedLine> {
    Ok(BoundedLine {
        ca: object.string("ca")?.to_owned(),
        principal: object.string("principal")?.to_owned(),
        command: optional(object.string("command")?),
        from: optional(object.string("from")?),
    })
}

fn delegation(object: &Object) -> Typed<Delegation> {
    Ok(Delegation {
        keys: key_lines(object.list("keys")?, "a delegate's key")?,
        quorum: object.uint("quorum")?,
        expires: object.int("expires")?,
        scope: scope(object.object("scope")?)?,
    })
}

fn scope(object: &Object) -> Typed<Scope> {
    Ok(Scope {
        hosts: strings(object.list("hosts")?)?,
        kinds: strings(object.list("kinds")?)?,
        accounts: strings(object.list("accounts")?)?,
    })
}
