use jiff::Timestamp;
use uuid::Uuid;

use crate::db::entities::MailOutboxRow;
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::Message;
use crate::models::account::normalize_email;

/// One recipient's copy of a message in the outbox.
#[derive(Debug, Clone)]
pub struct SentMessage {
    pub id: Uuid,
    pub recipient: String,
    pub sent: Timestamp,
    pub from: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Mail "sent" by the database mailer. Nothing is delivered: this is the
/// record, readable with `bastion mail`.
#[derive(Debug, Clone, Copy)]
pub struct Outbox<'a> {
    database: &'a Database,
}

impl<'a> Outbox<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Record a message, with one outbox entry per recipient, in one transaction.
    pub async fn record(&self, message: &Message) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let sent = time::to_db(self.database.clock().now());
        for recipient in &message.to {
            MailOutboxRow::create()
                .id(Uuid::now_v7())
                .recipient(normalize_email(recipient))
                .sender(&message.from)
                .subject(&message.subject)
                .text(&message.text)
                .html(&message.html)
                .sent_at(sent)
                .exec(&mut tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Sent messages, oldest first: everything, or only what went to `recipient`.
    pub async fn list(&self, recipient: Option<&str>) -> Result<Vec<SentMessage>> {
        let mut db = self.database.handle();
        let rows = match recipient {
            Some(recipient) => {
                MailOutboxRow::filter_by_recipient(normalize_email(recipient))
                    .exec(&mut db)
                    .await?
            }
            None => MailOutboxRow::all().exec(&mut db).await?,
        };

        let mut messages = rows
            .into_iter()
            .map(|row| {
                Ok(SentMessage {
                    id: row.id,
                    recipient: row.recipient,
                    sent: time::from_db(row.sent_at)?,
                    from: row.sender,
                    subject: row.subject,
                    text: row.text,
                    html: row.html,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // Ids are time-ordered UUIDs, so they break ties between messages sent in
        // the same millisecond.
        messages.sort_by_key(|message| (message.sent, message.id));
        Ok(messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(to: &[&str], subject: &str) -> Message {
        Message {
            subject: subject.into(),
            text: "text body".into(),
            html: "<p>html body</p>".into(),
            to: to.iter().map(|s| s.to_string()).collect(),
            from: "noreply@localhost".into(),
        }
    }

    #[tokio::test]
    async fn each_recipient_gets_an_entry() {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        let outbox = database.outbox();

        outbox
            .record(&message(&["Alice@Example.com", "bob@example.com"], "hello"))
            .await
            .unwrap();
        outbox
            .record(&message(&["alice@example.com"], "again"))
            .await
            .unwrap();

        let alices = outbox.list(Some("ALICE@example.com")).await.unwrap();
        let subjects: Vec<&str> = alices.iter().map(|m| m.subject.as_str()).collect();
        assert_eq!(subjects, ["hello", "again"]);
        assert_eq!(alices[0].recipient, "alice@example.com");
        assert_eq!(alices[0].from, "noreply@localhost");
        assert_eq!(alices[0].text, "text body");
        assert_eq!(alices[0].html, "<p>html body</p>");

        assert_eq!(outbox.list(Some("bob@example.com")).await.unwrap().len(), 1);
        assert_eq!(outbox.list(None).await.unwrap().len(), 3);
        assert!(
            outbox
                .list(Some("nobody@example.com"))
                .await
                .unwrap()
                .is_empty()
        );
    }
}
