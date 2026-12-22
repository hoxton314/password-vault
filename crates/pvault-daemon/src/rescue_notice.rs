//! Desktop notifications when this computer's rescue copy (D119) is no longer kept up to date
//! ([`RescueNotice`], at most one per unlock). A copy that quietly stopped would be found out only when
//! it is needed.

use std::collections::HashMap;

use tokio::sync::broadcast::{self, error::RecvError};
use zbus::{Connection, Variant};

use crate::backend::RescueNotice;
use crate::nudge::{NOTIFICATIONS, NOTIFICATIONS_PATH};

const DAY_MS: u64 = 24 * 3600 * 1000;

/// The summary and body of `n`.
fn text(n: RescueNotice, now_ms: u64) -> (&'static str, String) {
    match n {
        RescueNotice::NeedsTurningOn => (
            "The rescue copy is no longer updated",
            "Its settings don't match your current master password, or were changed. Turn it on again: \
             pvault rescue-copy on"
                .into(),
        ),
        RescueNotice::Failing(at) => (
            "The rescue copy is out of date",
            format!(
                "{} See why: pvault rescue-copy status",
                match at {
                    Some(at) => format!(
                        "New copies fail; the last one is {} days old.",
                        now_ms.abs_diff(at) / DAY_MS
                    ),
                    None => "New copies fail, and there is no usable one.".into(),
                }
            ),
        ),
    }
}

/// Shows every notice of `notices` on the session bus `conn`, until the daemon ends.
pub fn start(conn: Connection, mut notices: broadcast::Receiver<RescueNotice>) {
    tokio::spawn(async move {
        loop {
            let n = match notices.recv().await {
                Ok(n) => n,
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return,
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            let (summary, body) = text(n, now);
            let hints: HashMap<&str, Variant<'_>> = HashMap::from([
                ("urgency", Variant::U8(1)),
                (
                    "desktop-entry",
                    Variant::from(pvault_native::desktop::APP_ID),
                ),
            ]);
            let sent = conn
                .call_method(
                    Some(NOTIFICATIONS),
                    NOTIFICATIONS_PATH,
                    Some(NOTIFICATIONS),
                    "Notify",
                    &(
                        "Password Vault",
                        0u32,
                        pvault_native::desktop::APP_ID,
                        summary,
                        body.as_str(),
                        Vec::<&str>::new(),
                        hints,
                        -1i32,
                    ),
                )
                .await;
            if let Err(e) = sent {
                tracing::info!(error = %e, "rescue copy: no notification server");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_how_old_the_copy_is() {
        let (_, body) = text(RescueNotice::Failing(Some(DAY_MS)), 5 * DAY_MS + 1);
        assert!(body.contains("4 days old"), "{body}");
        let (_, body) = text(RescueNotice::Failing(None), DAY_MS);
        assert!(body.contains("no usable one"), "{body}");
        let (_, body) = text(RescueNotice::NeedsTurningOn, 0);
        assert!(body.contains("rescue-copy on"), "{body}");
    }
}
