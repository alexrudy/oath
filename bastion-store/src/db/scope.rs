use crate::error::{Error, Result};
use oath_types::{Scope, ScopeSet};

/// Parse stored scopes into a set. A scope which does not parse is an internal error.
pub fn from_db<'s, I: Iterator<Item = &'s str>>(scopes: I) -> Result<ScopeSet> {
    scopes
        .map(|s| {
            s.parse::<Scope>()
                .map_err(|e| Error::internal(format!("invalid stored scope {s:?}: {e}")))
        })
        .collect()
}
