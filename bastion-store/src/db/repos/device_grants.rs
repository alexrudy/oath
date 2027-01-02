use crate::models::UserCode;
use std::time::Duration;

use jiff::Timestamp;

use super::authorizations;
use crate::db::entities::DeviceGrantRow;
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::device::SLOW_DOWN_STEP;
use crate::models::{AccountId, DeviceGrant, DeviceStatus};

/// A person's answer to a device's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Let the device act for this account.
    Approve(AccountId),
    /// Refuse the device.
    Deny,
}

/// What answering a device's request did.
#[derive(Debug, Clone)]
pub enum Decided {
    /// The answer is recorded. Holds the request as it was asked.
    Recorded(Box<DeviceGrant>),

    /// No request has this user code.
    Unknown,

    /// The request ran out of time before it was answered.
    Expired,

    /// The request was answered already, and an answer is not changed.
    Answered,

    /// The request was approved for an account which does not exist. Nothing is
    /// recorded, and the request stays pending.
    AccountNotFound,
}

/// What a device learns by polling.
#[derive(Debug, Clone)]
pub enum Polled {
    /// No request has this device code, or it was collected already.
    Unknown,

    /// The request belongs to another client. It is spent.
    OtherClient,

    /// The request ran out of time. The device is told so until the request is purged.
    Expired,

    /// Nobody has answered yet.
    Pending,

    /// The device polled before its interval was up. The interval is now longer.
    SlowDown,

    /// The person refused. The request is spent.
    Denied,

    /// The person allowed the device. The request is spent: this is the only time the
    /// device gets it.
    Approved(Box<DeviceGrant>),
}

/// Device authorization requests: a device asks, a person answers elsewhere, and the
/// device collects the answer once.
#[derive(Debug, Clone, Copy)]
pub struct DeviceGrants<'a> {
    database: &'a Database,
}

impl<'a> DeviceGrants<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Store a new request. Returns `false`, storing nothing, if a live request has the
    /// same user code: the caller makes another.
    pub async fn create(&self, grant: &DeviceGrant) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        if let Some(holder) = DeviceGrantRow::filter_by_user_code(grant.user_code.reveal())
            .first()
            .exec(&mut tx)
            .await?
        {
            if holder.expires_at >= time::to_db(self.database.clock().now()) {
                return Ok(false);
            }
            // The code is free again, once its request is out of time.
            holder.delete().exec(&mut tx).await?;
        }

        DeviceGrantRow::create()
            .device_code_hash(&grant.device_code_hash)
            .user_code(grant.user_code.reveal())
            .client_id(&grant.client_id)
            .scope(grant.scope.clone().map(|s| s.to_string()))
            .resource(super::resources::join(&grant.resources))
            .status(status_name(grant.status))
            .account_id(account_of(grant.status))
            .created_at(time::to_db(grant.created_at))
            .expires_at(time::to_db(grant.expires_at))
            .interval_ms(duration_to_db(grant.interval))
            .last_polled_at(grant.last_polled.map(time::to_db))
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// The request with this user code, as long as it has not run out of time.
    pub async fn find_by_user_code(&self, user_code: &UserCode) -> Result<Option<DeviceGrant>> {
        let mut db = self.database.handle();
        let row = DeviceGrantRow::filter_by_user_code(user_code.reveal())
            .first()
            .exec(&mut db)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let grant = from_row(&row)?;
        Ok((!grant.is_expired(self.database.clock().now())).then_some(grant))
    }

    /// Record a person's answer to the request with this user code.
    ///
    /// An approval also authorizes the client for the account, with the scopes the
    /// request asked for. The check, the answer and the authorization are one
    /// transaction: if any of them fails, nothing is recorded, and the request stays
    /// pending. So a request is answered once even when two answers race, and an
    /// approval is never recorded without the authorization.
    pub async fn decide(&self, user_code: &UserCode, decision: Decision) -> Result<Decided> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = DeviceGrantRow::filter_by_user_code(user_code.reveal())
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(Decided::Unknown);
        };

        let grant = from_row(&row)?;
        if grant.is_expired(self.database.clock().now()) {
            return Ok(Decided::Expired);
        }
        if grant.status != DeviceStatus::Pending {
            return Ok(Decided::Answered);
        }

        let status = match decision {
            Decision::Approve(account) => DeviceStatus::Approved(account),
            Decision::Deny => DeviceStatus::Denied,
        };
        if let Decision::Approve(account) = decision {
            let scopes = grant.scope.clone().unwrap_or_default();
            let authorized = authorizations::grant_in(
                &mut tx,
                account,
                &grant.client_id,
                &scopes,
                &grant.resources,
            )
            .await?;
            if authorized.is_none() {
                return Ok(Decided::AccountNotFound);
            }
        }
        DeviceGrantRow::filter_by_device_code_hash(&grant.device_code_hash)
            .update()
            .status(status_name(status))
            .account_id(account_of(status))
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(Decided::Recorded(Box::new(grant)))
    }

    /// A device polls with the hash of its device code.
    ///
    /// Everything happens in one transaction: the timing of the poll, the answer, and
    /// spending the request, so several polls racing for one approved request get it
    /// once. A poll before `interval` has passed since the last makes the interval
    /// longer by [`SLOW_DOWN_STEP`] and counts as a poll.
    pub async fn poll(
        &self,
        device_code_hash: &str,
        client_id: &str,
        now: Timestamp,
    ) -> Result<Polled> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = DeviceGrantRow::filter_by_device_code_hash(device_code_hash)
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(Polled::Unknown);
        };
        let grant = from_row(&row)?;

        if grant.client_id != client_id {
            row.delete().exec(&mut tx).await?;
            tx.commit().await?;
            return Ok(Polled::OtherClient);
        }

        if now > grant.expires_at {
            return Ok(Polled::Expired);
        }

        let too_soon = grant.last_polled.is_some_and(|last| {
            let waited = now.duration_since(last);
            // A clock which went backwards is a wait of nothing.
            waited.is_negative() || waited.unsigned_abs() < grant.interval
        });
        if too_soon {
            DeviceGrantRow::filter_by_device_code_hash(device_code_hash)
                .update()
                .interval_ms(duration_to_db(grant.interval + SLOW_DOWN_STEP))
                .last_polled_at(Some(time::to_db(now)))
                .exec(&mut tx)
                .await?;
            tx.commit().await?;
            return Ok(Polled::SlowDown);
        }

        match grant.status {
            DeviceStatus::Pending => {
                DeviceGrantRow::filter_by_device_code_hash(device_code_hash)
                    .update()
                    .last_polled_at(Some(time::to_db(now)))
                    .exec(&mut tx)
                    .await?;
                tx.commit().await?;
                Ok(Polled::Pending)
            }
            DeviceStatus::Denied => {
                row.delete().exec(&mut tx).await?;
                tx.commit().await?;
                Ok(Polled::Denied)
            }
            DeviceStatus::Approved(_) => {
                row.delete().exec(&mut tx).await?;
                tx.commit().await?;
                Ok(Polled::Approved(Box::new(grant)))
            }
        }
    }

    /// Delete every request that has run out of time.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        DeviceGrantRow::filter(
            DeviceGrantRow::fields()
                .expires_at()
                .lt(time::to_db(self.database.clock().now())),
        )
        .delete()
        .exec(&mut db)
        .await?;
        Ok(())
    }
}

fn status_name(status: DeviceStatus) -> &'static str {
    match status {
        DeviceStatus::Pending => "pending",
        DeviceStatus::Approved(_) => "approved",
        DeviceStatus::Denied => "denied",
    }
}

fn account_of(status: DeviceStatus) -> Option<uuid::Uuid> {
    match status {
        DeviceStatus::Approved(account) => Some(account.uuid()),
        _ => None,
    }
}

fn duration_to_db(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn from_row(row: &DeviceGrantRow) -> Result<DeviceGrant> {
    let status = match (row.status.as_str(), row.account_id) {
        ("pending", None) => DeviceStatus::Pending,
        ("denied", None) => DeviceStatus::Denied,
        ("approved", Some(account)) => DeviceStatus::Approved(AccountId::new(account)),
        (status, account) => {
            return Err(Error::internal(format!(
                "invalid stored device grant status {status:?} with account {account:?}"
            )));
        }
    };
    Ok(DeviceGrant {
        device_code_hash: row.device_code_hash.clone(),
        user_code: row.user_code.clone().into(),
        client_id: row.client_id.clone(),
        scope: row
            .scope
            .as_deref()
            .map(|s| {
                s.parse()
                    .map_err(|e| Error::internal(format!("invalid scope set {s:?} stored: {e}")))
            })
            .transpose()?,
        resources: super::resources::split(row.resource.as_deref()),
        status,
        created_at: time::from_db(row.created_at)?,
        expires_at: time::from_db(row.expires_at)?,
        interval: Duration::from_millis(u64::try_from(row.interval_ms).unwrap_or_default()),
        last_polled: row.last_polled_at.map(time::from_db).transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::device::hash_device_code;
    use crate::models::{Account, DeviceCode};
    use oath_types::ScopeSet;
    use uuid::Uuid;

    const CLIENT: &str = "cli";
    const INTERVAL: Duration = Duration::from_secs(5);

    /// The account which answers the requests in these tests.
    fn account() -> AccountId {
        AccountId::new(Uuid::from_u128(1))
    }

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        save_owner(&database).await;
        database
    }

    async fn save_owner(database: &Database) {
        let mut owner = Account::new("owner@example.com".to_string());
        owner.id = account();
        database.accounts().save(&owner).await.unwrap();
    }

    fn user(code: &str) -> UserCode {
        UserCode::from(code.to_owned())
    }

    fn hash(code: &str) -> String {
        hash_device_code(&DeviceCode::from(code.to_owned()))
    }

    fn grant(device_code: &str, user_code: &str, ttl: Duration) -> DeviceGrant {
        DeviceGrant::new(
            &DeviceCode::from(device_code.to_owned()),
            UserCode::from(user_code.to_owned()),
            CLIENT.into(),
            Some("openid email".parse().unwrap()),
            ttl,
            INTERVAL,
            Timestamp::now(),
        )
    }

    fn live(device_code: &str, user_code: &str) -> DeviceGrant {
        grant(device_code, user_code, Duration::from_secs(600))
    }

    /// `seconds` after the request was made.
    fn after(grant: &DeviceGrant, seconds: u64) -> Timestamp {
        grant.created_at + Duration::from_secs(seconds)
    }

    #[tokio::test]
    async fn a_request_round_trips_by_user_code() {
        let database = database().await;
        let original = live("dev", "BCDFGHJK");
        assert!(database.device_grants().create(&original).await.unwrap());

        let found = database
            .device_grants()
            .find_by_user_code(&user("BCDFGHJK"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.device_code_hash, hash("dev"));
        assert_eq!(found.client_id, CLIENT);
        assert_eq!(found.scope, original.scope);
        assert_eq!(found.status, DeviceStatus::Pending);
        assert_eq!(found.interval, INTERVAL);
        assert_eq!(found.last_polled, None);
        assert_eq!(
            found.expires_at.as_millisecond(),
            original.expires_at.as_millisecond()
        );

        assert!(
            database
                .device_grants()
                .find_by_user_code(&user("WXYZWXYZ"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_request_without_a_scope_stays_without_one() {
        let database = database().await;
        let mut plain = live("dev", "BCDFGHJK");
        plain.scope = None;
        database.device_grants().create(&plain).await.unwrap();

        let found = database
            .device_grants()
            .find_by_user_code(&user("BCDFGHJK"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.scope, None);
    }

    #[tokio::test]
    async fn an_expired_request_is_not_found_by_its_user_code() {
        let database = database().await;
        let mut stale = live("dev", "BCDFGHJK");
        stale.expires_at = stale.created_at - Duration::from_secs(1);
        database.device_grants().create(&stale).await.unwrap();

        assert!(
            database
                .device_grants()
                .find_by_user_code(&user("BCDFGHJK"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_live_user_code_is_not_given_twice() {
        let database = database().await;
        let grants = database.device_grants();
        assert!(grants.create(&live("one", "BCDFGHJK")).await.unwrap());
        assert!(!grants.create(&live("two", "BCDFGHJK")).await.unwrap());

        // The second request was not stored.
        let polled = grants
            .poll(&hash("two"), CLIENT, Timestamp::now())
            .await
            .unwrap();
        assert!(matches!(polled, Polled::Unknown), "{polled:?}");
    }

    #[tokio::test]
    async fn an_expired_user_code_is_given_again() {
        let database = database().await;
        let grants = database.device_grants();
        let mut stale = live("old", "BCDFGHJK");
        stale.expires_at = stale.created_at - Duration::from_secs(1);
        grants.create(&stale).await.unwrap();

        assert!(grants.create(&live("new", "BCDFGHJK")).await.unwrap());
        let found = grants
            .find_by_user_code(&user("BCDFGHJK"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.device_code_hash, hash("new"));
    }

    #[tokio::test]
    async fn polling_a_request_nobody_answered_is_pending() {
        let database = database().await;
        let request = live("dev", "BCDFGHJK");
        database.device_grants().create(&request).await.unwrap();

        let polled = database
            .device_grants()
            .poll(&hash("dev"), CLIENT, after(&request, 10))
            .await
            .unwrap();
        assert!(matches!(polled, Polled::Pending), "{polled:?}");
    }

    #[tokio::test]
    async fn an_unknown_device_code_is_unknown() {
        let database = database().await;
        let polled = database
            .device_grants()
            .poll(&hash("never"), CLIENT, Timestamp::now())
            .await
            .unwrap();
        assert!(matches!(polled, Polled::Unknown), "{polled:?}");
    }

    #[tokio::test]
    async fn an_approved_request_is_collected_once() {
        let database = database().await;
        let grants = database.device_grants();
        let request = live("dev", "BCDFGHJK");
        grants.create(&request).await.unwrap();

        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();
        assert!(matches!(decided, Decided::Recorded(_)), "{decided:?}");

        let polled = grants
            .poll(&hash("dev"), CLIENT, after(&request, 10))
            .await
            .unwrap();
        let Polled::Approved(approved) = polled else {
            panic!("{polled:?}");
        };
        assert_eq!(approved.status, DeviceStatus::Approved(account()));
        assert_eq!(approved.scope, request.scope);

        let again = grants
            .poll(&hash("dev"), CLIENT, after(&request, 20))
            .await
            .unwrap();
        assert!(matches!(again, Polled::Unknown), "{again:?}");
        assert!(
            grants
                .find_by_user_code(&user("BCDFGHJK"))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_denied_request_says_so_once() {
        let database = database().await;
        let grants = database.device_grants();
        let request = live("dev", "BCDFGHJK");
        grants.create(&request).await.unwrap();
        grants
            .decide(&user("BCDFGHJK"), Decision::Deny)
            .await
            .unwrap();

        let polled = grants
            .poll(&hash("dev"), CLIENT, after(&request, 10))
            .await
            .unwrap();
        assert!(matches!(polled, Polled::Denied), "{polled:?}");
        let again = grants
            .poll(&hash("dev"), CLIENT, after(&request, 20))
            .await
            .unwrap();
        assert!(matches!(again, Polled::Unknown), "{again:?}");
    }

    #[tokio::test]
    async fn an_approval_records_the_answer_and_the_authorization() {
        let database = database().await;
        let grants = database.device_grants();
        grants.create(&live("dev", "BCDFGHJK")).await.unwrap();

        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();
        assert!(matches!(decided, Decided::Recorded(_)), "{decided:?}");

        let authorization = database
            .authorizations()
            .get(account(), CLIENT)
            .await
            .unwrap()
            .expect("the approval authorizes the client");
        assert_eq!(
            authorization.scopes,
            "openid email".parse::<ScopeSet>().unwrap()
        );
    }

    #[tokio::test]
    async fn an_approval_of_an_expired_request_authorizes_nothing() {
        let database = database().await;
        let grants = database.device_grants();
        let mut stale = live("dev", "BCDFGHJK");
        stale.expires_at = stale.created_at - Duration::from_secs(1);
        grants.create(&stale).await.unwrap();

        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();
        assert!(matches!(decided, Decided::Expired), "{decided:?}");
        assert!(
            database
                .authorizations()
                .get(account(), CLIENT)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_approval_of_an_answered_request_authorizes_nothing() {
        let database = database().await;
        let grants = database.device_grants();
        grants.create(&live("dev", "BCDFGHJK")).await.unwrap();
        grants
            .decide(&user("BCDFGHJK"), Decision::Deny)
            .await
            .unwrap();

        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();
        assert!(matches!(decided, Decided::Answered), "{decided:?}");
        assert!(
            database
                .authorizations()
                .get(account(), CLIENT)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_approval_for_a_missing_account_leaves_the_request_pending() {
        let database = database().await;
        let grants = database.device_grants();
        grants.create(&live("dev", "BCDFGHJK")).await.unwrap();
        let missing = AccountId::generate();

        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Approve(missing))
            .await
            .unwrap();
        assert!(matches!(decided, Decided::AccountNotFound), "{decided:?}");
        assert!(
            database
                .authorizations()
                .get(missing, CLIENT)
                .await
                .unwrap()
                .is_none()
        );
        let pending = grants
            .find_by_user_code(&user("BCDFGHJK"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.status, DeviceStatus::Pending);

        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();
        assert!(matches!(decided, Decided::Recorded(_)), "{decided:?}");
    }

    #[tokio::test]
    async fn an_answer_is_not_changed() {
        let database = database().await;
        let grants = database.device_grants();
        grants.create(&live("dev", "BCDFGHJK")).await.unwrap();

        grants
            .decide(&user("BCDFGHJK"), Decision::Deny)
            .await
            .unwrap();
        for decision in [Decision::Deny, Decision::Approve(account())] {
            let decided = grants.decide(&user("BCDFGHJK"), decision).await.unwrap();
            assert!(matches!(decided, Decided::Answered), "{decided:?}");
        }
    }

    #[tokio::test]
    async fn only_a_live_known_request_can_be_answered() {
        let database = database().await;
        let grants = database.device_grants();

        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Deny)
            .await
            .unwrap();
        assert!(matches!(decided, Decided::Unknown), "{decided:?}");

        let mut stale = live("dev", "BCDFGHJK");
        stale.expires_at = stale.created_at - Duration::from_secs(1);
        grants.create(&stale).await.unwrap();
        let decided = grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();
        assert!(matches!(decided, Decided::Expired), "{decided:?}");
    }

    #[tokio::test]
    async fn an_expired_request_is_expired_every_time_it_is_polled() {
        let database = database().await;
        let grants = database.device_grants();
        let request = grant("dev", "BCDFGHJK", Duration::from_secs(60));
        grants.create(&request).await.unwrap();
        // Approval after the fact changes nothing: it came too late.
        grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();

        for seconds in [61, 120, 300] {
            let polled = grants
                .poll(&hash("dev"), CLIENT, after(&request, seconds))
                .await
                .unwrap();
            assert!(matches!(polled, Polled::Expired), "{polled:?}");
        }
    }

    #[tokio::test]
    async fn polling_too_soon_slows_the_device_down() {
        let database = database().await;
        let grants = database.device_grants();
        let request = live("dev", "BCDFGHJK");
        grants.create(&request).await.unwrap();
        let hash = hash("dev");

        let first = grants
            .poll(&hash, CLIENT, after(&request, 10))
            .await
            .unwrap();
        assert!(matches!(first, Polled::Pending), "{first:?}");

        let early = grants
            .poll(&hash, CLIENT, after(&request, 12))
            .await
            .unwrap();
        assert!(matches!(early, Polled::SlowDown), "{early:?}");

        // The interval is 10 seconds now, and the early poll counted: 5 seconds after
        // it is still too soon, and slows the device down again.
        let still_early = grants
            .poll(&hash, CLIENT, after(&request, 17))
            .await
            .unwrap();
        assert!(matches!(still_early, Polled::SlowDown), "{still_early:?}");

        // 15 seconds after the last poll is enough.
        let patient = grants
            .poll(&hash, CLIENT, after(&request, 32))
            .await
            .unwrap();
        assert!(matches!(patient, Polled::Pending), "{patient:?}");

        let stored = grants
            .find_by_user_code(&user("BCDFGHJK"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.interval, INTERVAL + SLOW_DOWN_STEP * 2);
    }

    #[tokio::test]
    async fn a_device_which_polls_in_time_is_not_slowed() {
        let database = database().await;
        let grants = database.device_grants();
        let request = live("dev", "BCDFGHJK");
        grants.create(&request).await.unwrap();
        let hash = hash("dev");

        for seconds in [5, 10, 15, 20] {
            let polled = grants
                .poll(&hash, CLIENT, after(&request, seconds))
                .await
                .unwrap();
            assert!(matches!(polled, Polled::Pending), "{seconds}: {polled:?}");
        }
        let stored = grants
            .find_by_user_code(&user("BCDFGHJK"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.interval, INTERVAL);
    }

    #[tokio::test]
    async fn a_slowed_device_still_gets_its_answer_once_it_waits() {
        let database = database().await;
        let grants = database.device_grants();
        let request = live("dev", "BCDFGHJK");
        grants.create(&request).await.unwrap();
        let hash = hash("dev");

        grants
            .poll(&hash, CLIENT, after(&request, 1))
            .await
            .unwrap();
        let early = grants
            .poll(&hash, CLIENT, after(&request, 2))
            .await
            .unwrap();
        assert!(matches!(early, Polled::SlowDown));
        grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();

        // An approved request is still not handed to a device which polls too fast.
        let rushed = grants
            .poll(&hash, CLIENT, after(&request, 3))
            .await
            .unwrap();
        assert!(matches!(rushed, Polled::SlowDown), "{rushed:?}");
        let patient = grants
            .poll(&hash, CLIENT, after(&request, 20))
            .await
            .unwrap();
        assert!(matches!(patient, Polled::Approved(_)), "{patient:?}");
    }

    #[tokio::test]
    async fn another_client_cannot_collect_a_request_and_spends_it() {
        let database = database().await;
        let grants = database.device_grants();
        let request = live("dev", "BCDFGHJK");
        grants.create(&request).await.unwrap();
        grants
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();
        let hash = hash("dev");

        let other = grants
            .poll(&hash, "other", after(&request, 10))
            .await
            .unwrap();
        assert!(matches!(other, Polled::OtherClient), "{other:?}");

        let owner = grants
            .poll(&hash, CLIENT, after(&request, 20))
            .await
            .unwrap();
        assert!(matches!(owner, Polled::Unknown), "{owner:?}");
    }

    #[tokio::test]
    async fn delete_expired_keeps_live_requests() {
        let database = database().await;
        let grants = database.device_grants();
        let mut stale = live("old", "BCDFGHJK");
        stale.expires_at = stale.created_at - Duration::from_secs(60);
        grants.create(&stale).await.unwrap();
        grants.create(&live("new", "WXYZWXYZ")).await.unwrap();

        grants.delete_expired().await.unwrap();

        let old = grants
            .poll(&hash("old"), CLIENT, Timestamp::now())
            .await
            .unwrap();
        assert!(matches!(old, Polled::Unknown), "{old:?}");
        assert!(
            grants
                .find_by_user_code(&user("WXYZWXYZ"))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn purging_expired_data_includes_device_requests() {
        let database = database().await;
        let mut stale = live("old", "BCDFGHJK");
        stale.expires_at = stale.created_at - Duration::from_secs(60);
        database.device_grants().create(&stale).await.unwrap();

        database.purge_expired().await.unwrap();

        let polled = database
            .device_grants()
            .poll(&hash("old"), CLIENT, Timestamp::now())
            .await
            .unwrap();
        assert!(matches!(polled, Polled::Unknown), "{polled:?}");
    }

    /// An approved request must reach exactly one of several racing polls, or a replayed
    /// device code could mint a second set of tokens.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_polls_collect_an_approval_exactly_once() {
        let directory = tempfile::tempdir().unwrap();
        let config = crate::db::DatabaseConfig {
            path: directory.path().join("bastion.db"),
            backup: None,
        };
        let database = Database::connect(&config).await.unwrap();
        database.migrate().await.unwrap();
        save_owner(&database).await;
        let request = live("dev", "BCDFGHJK");
        database.device_grants().create(&request).await.unwrap();
        database
            .device_grants()
            .decide(&user("BCDFGHJK"), Decision::Approve(account()))
            .await
            .unwrap();

        let now = after(&request, 10);
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let database = database.clone();
            tasks.push(tokio::spawn(async move {
                database
                    .device_grants()
                    .poll(&hash("dev"), CLIENT, now)
                    .await
                    .unwrap()
            }));
        }
        let mut winners = 0;
        for task in tasks {
            if matches!(task.await.unwrap(), Polled::Approved(_)) {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);
    }

    /// Two people answering one request at once: one answer wins, and it is kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_answers_record_exactly_one() {
        let directory = tempfile::tempdir().unwrap();
        let config = crate::db::DatabaseConfig {
            path: directory.path().join("bastion.db"),
            backup: None,
        };
        let database = Database::connect(&config).await.unwrap();
        database.migrate().await.unwrap();
        save_owner(&database).await;
        database
            .device_grants()
            .create(&live("dev", "BCDFGHJK"))
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let database = database.clone();
            tasks.push(tokio::spawn(async move {
                database
                    .device_grants()
                    .decide(&user("BCDFGHJK"), Decision::Approve(account()))
                    .await
                    .unwrap()
            }));
        }
        let mut recorded = 0;
        for task in tasks {
            if matches!(task.await.unwrap(), Decided::Recorded(_)) {
                recorded += 1;
            }
        }
        assert_eq!(recorded, 1);
    }
}
