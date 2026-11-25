use crate::error::{Error, Result};
use oath_types::{Scope, ScopeSet};

pub fn from_db<'s, I: Iterator<Item = &'s str>>(scopes: I) -> Result<ScopeSet> {
    scopes
        .map(|s| {
            s.parse::<Scope>()
                .map_err(|e| Error::internal(format!("invalid stored scope {s:?}: {e}")))
        })
        .collect()
}
