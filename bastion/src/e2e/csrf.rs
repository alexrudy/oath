//! CSRF tokens in the running application.

use std::time::Duration;

use crate::testing::TestApp;

#[tokio::test]
async fn a_token_expires_when_the_clock_passes_its_life() {
    let app = TestApp::spawn().await;
    let token = app.csrf();
    app.state.csrf_manager.verify_token(&token).unwrap();

    app.state.db.clock().advance(Duration::from_hours(24 * 365));

    assert!(app.state.csrf_manager.verify_token(&token).is_err());
}
