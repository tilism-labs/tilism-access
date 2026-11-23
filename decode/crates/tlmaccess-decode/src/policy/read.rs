//! Types a document that the canonical reader has read: copies each field of the object tables of policydoc.md into
//! the typed document and parses its key lines. Every rule that reads the document is in `rules`, and this module
//! refuses only what a typed value cannot hold.

use super::document::{Agent, CaHost, Delegation, Doc, Grant, Host, Scope, Service, Services};
use crate::canonical::Object;
use crate::document::{
    Fault, Typed, entries, key_line, key_lines, non_zero, objects, optional, optional_key,
    read_admin_key, read_read_key, read_role, strings,
};

/// Types the policy object. The key lines are parsed here, so a key line that no key can be made of is refused as
/// the document is typed, before any rule runs.
pub(super) fn document(object: &Object) -> Typed<Doc> {
    Ok(Doc {
        tenant: object.string("tenant")?.to_owned(),
        version: object.uint("version")?,
        previous: optional(object.string("previous")?),
        expires: object.int("expires")?,
        admin_keys: objects(object.list("admin_keys")?, read_admin_key)?,
        admin_threshold: object.uint("admin_threshold")?,
        read_keys: objects(object.list("read_keys")?, read_read_key)?,
        routine_ca: optional_key(object.string("routine_ca")?, "the routine CA key")?,
        routine_ca_operator: optional(object.string("routine_ca_operator")?),
        ca_host: object
            .optional_object("ca_host")?
            .map(ca_host)
            .transpose()?,
        narrowing_key: optional_key(object.string("narrowing_key")?, "the narrowing key")?,
        sync_keys: key_lines(object.list("sync_keys")?, "a sync key")?,
        routine_sync_hours: non_zero(object.uint("routine_sync_hours")?),
        break_glass: key_lines(object.list("break_glass")?, "a break-glass key")?,
        revoked_host_keys: key_lines(object.list("revoked_host_keys")?, "a revoked host key")?,
        hosts: entries(object.map("hosts")?, host)?,
        agents: entries(object.map("agents")?, agent)?,
        roles: entries(object.map("roles")?, read_role)?,
        grants: objects(object.list("grants")?, grant)?,
        delegations: entries(object.map("delegations")?, delegation)?,
        services: object
            .optional_object("services")?
            .map(services)
            .transpose()?,
    })
}

/// The first clause of rule 6, that a `ca_host` writes both of its fields, is refused here, because a [`CaHost`]
/// holds a key line and so has no empty state.
fn ca_host(object: &Object) -> Typed<CaHost> {
    let (name, relay_key) = (object.string("name")?, object.string("relay_key")?);
    if name.is_empty() || relay_key.is_empty() {
        return Err(Fault::invalid("ca_host needs a name and a relay_key"));
    }
    Ok(CaHost {
        name: name.to_owned(),
        relay_key: key_line(relay_key, "the CA host's relay key")?,
    })
}

fn host(object: &Object) -> Typed<Host> {
    Ok(Host {
        names: strings(object.list("names")?)?,
        addrs: strings(object.list("addrs")?)?,
        port: non_zero(object.uint("port")?),
        tags: strings(object.list("tags")?)?,
        target: optional(object.string("target")?),
        strict: object.boolean("strict")?,
        sudo: object.boolean("sudo")?,
        root_account: optional(object.string("root_account")?),
        roles: entries(object.map("roles")?, read_role)?,
    })
}

fn agent(object: &Object) -> Typed<Agent> {
    Ok(Agent {
        key: key_line(object.string("key")?, "an agent's key")?,
        from: optional(object.string("from")?),
    })
}

fn grant(object: &Object) -> Typed<Grant> {
    Ok(Grant {
        who: object.string("who")?.to_owned(),
        as_name: object.string("as")?.to_owned(),
        on: object.string("on")?.to_owned(),
        ttl_s: non_zero(object.uint("ttl_s")?),
        command: optional(object.string("command")?),
        approval: optional(object.string("approval")?),
        max_s: non_zero(object.uint("max_s")?),
        envelope: object.boolean("envelope")?,
        commands: strings(object.list("commands")?)?,
    })
}

fn delegation(object: &Object) -> Typed<Delegation> {
    Ok(Delegation {
        keys: key_lines(object.list("keys")?, "a delegate's key")?,
        quorum: object.uint("quorum")?,
        expires: object.int("expires")?,
        scope: scope(object.object("scope")?)?,
        host: optional(object.string("host")?),
    })
}

fn scope(object: &Object) -> Typed<Scope> {
    Ok(Scope {
        hosts: strings(object.list("hosts")?)?,
        kinds: strings(object.list("kinds")?)?,
        accounts: strings(object.list("accounts")?)?,
        agents: strings(object.list("agents")?)?,
        commands: strings(object.list("commands")?)?,
        max_ttl_s: non_zero(object.uint("max_ttl_s")?),
    })
}

fn services(object: &Object) -> Typed<Services> {
    Ok(Services {
        coordinator: service(
            object.string("coordinator_url")?,
            object.string("coordinator_pin")?,
            object.string("coordinator_root")?,
        ),
        ca: service(
            object.string("ca_url")?,
            object.string("ca_pin")?,
            object.string("ca_root")?,
        ),
        console_url: optional(object.string("console_url")?),
    })
}

/// A service is there when the document writes any of its 3 fields.
fn service(url: &str, pin: &str, root: &str) -> Option<Service> {
    let service = Service {
        url: optional(url),
        pin: optional(pin),
        root: optional(root),
    };
    (service.url.is_some() || service.pin.is_some() || service.root.is_some()).then_some(service)
}
