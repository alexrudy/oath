//! Bastion's own roles, and whether what an account may do fits a client's schema.

use bastion_api::AccountGrants;
use oath_grants::{Grants, Schema};

use crate::error::{Error, Result};

/// The role which lets an account manage a client's trusted publishers, within the client's
/// ceiling (see `reference/CLIENT_PUBLISHERS.md`).
pub const PUBLISHERS_ROLE: &str = "bastion:publishers";

/// The roles Bastion itself defines. They are not in any client's schema, which is the client's
/// own vocabulary: a role that changes Bastion's behaviour is Bastion's to name.
pub const BASTION_ROLES: [&str; 1] = [PUBLISHERS_ROLE];

/// Whether `name` is in Bastion's namespace of roles, `bastion:`. A client's schema may not
/// declare one, and a service is never told of one.
pub fn is_bastion_role(name: &str) -> bool {
    name.starts_with(crate::scope::NAMESPACE)
}

/// Refuse a schema that declares a role in Bastion's namespace. The schema is what a client's
/// managers can't change, but the client itself can, and a role it could name would be a role it
/// could define the meaning of.
pub(crate) fn check_schema_roles(schema: &Schema) -> std::result::Result<(), String> {
    match schema.roles().find(|role| is_bastion_role(role)) {
        Some(role) => Err(format!(
            "Role {role:?} is in Bastion's namespace, `{}`, which a schema may not use",
            crate::scope::NAMESPACE
        )),
        None => Ok(()),
    }
}

/// Check that `access` fits `schema`: the grants are valid for it, and each role is one of its
/// roles, or one of Bastion's own, which no schema lists. Returns it with the roles sorted and
/// without repeats, which is how it is kept.
///
/// A client without a schema may only hold Bastion's roles: grants and the schema's roles need
/// it.
pub(crate) fn fit(schema: Option<&Schema>, access: &AccountGrants) -> Result<AccountGrants> {
    match schema {
        Some(schema) => {
            Grants::from_details(schema, &access.grants)
                .map_err(|error| Error::invalid_request(format!("Invalid grants: {error}")))?;
        }
        None if !access.grants.is_empty() => {
            return Err(Error::invalid_request(
                "The client has no grants schema, so its accounts cannot have grants",
            ));
        }
        None => {}
    }
    let mut roles = access.roles.clone();
    roles.sort();
    roles.dedup();
    for role in &roles {
        if is_bastion_role(role) {
            if !BASTION_ROLES.contains(&role.as_str()) {
                return Err(Error::invalid_request(format!(
                    "{role:?} is not a role of Bastion's"
                )));
            }
        } else if !schema.is_some_and(|schema| schema.has_role(role)) {
            return Err(Error::invalid_request(match schema {
                Some(_) => format!("The client's grants schema has no role {role:?}"),
                None => format!(
                    "The client has no grants schema, so its accounts cannot have the role {role:?}"
                ),
            }));
        }
    }
    Ok(AccountGrants {
        grants: access.grants.clone(),
        roles,
    })
}
