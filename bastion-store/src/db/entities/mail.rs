use uuid::Uuid;

/// A message "sent" by the database mailer: one row per recipient.
#[derive(Debug, toasty::Model)]
#[table = "mail_outbox"]
pub struct MailOutboxRow {
    #[key]
    pub id: Uuid,

    #[index]
    pub recipient: String,

    pub sender: String,

    pub subject: String,

    pub text: String,

    pub html: String,

    pub sent_at: i64,
}
