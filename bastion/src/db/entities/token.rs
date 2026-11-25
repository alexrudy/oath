use uuid::Uuid;

/// A revoked access or refresh token, identified by its `jti`.
#[derive(Debug, toasty::Model)]
#[table = "revoked_tokens"]
pub struct RevokedTokenRow {
    #[key]
    pub jti: Uuid,

    pub revoked_at: i64,
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn row_impl_debug() {
        let row = RevokedTokenRow {
            jti: Uuid::new_v4(),
            revoked_at: 10,
        };

        assert!(format!("{:?}", row).contains("RevokedTokenRow"));
    }
}
