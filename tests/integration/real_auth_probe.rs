//! QA probe of the REAL Microsoft / Xbox Live / XSTS / Minecraft Services
//! endpoints (network required; no credentials, no login performed).
//!
//! This proves that the configured endpoints are reachable and that real
//! protocol error responses are parsed correctly. It is NOT a substitute for a
//! real login with an operator-provided Client ID and a Microsoft account that
//! owns Minecraft: Java Edition.
//!
//! Run with:
//!   cargo test -p horizon-tests --test real_auth_probe -- --ignored --nocapture

use horizon_auth::{AuthClient, AuthEndpoints, Pkce};
use serde_json::json;
use std::time::Duration;

#[test]
#[ignore]
fn probe_real_microsoft_xbox_and_minecraft_endpoints() {
    for k in [
        "HORIZON_MS_CLIENT_ID",
        "HORIZON_DISABLE_SECRET_SERVICE",
    ] {
        std::env::remove_var(k);
    }
    let endpoints = AuthEndpoints::default();
    let http = reqwest::blocking::Client::builder()
        .user_agent("HORIZON-CLI-AUTH-PROBE/0.2")
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    // 1. Reachability of all real endpoints used by the flow.
    for (name, url) in [
        ("authorize", endpoints.authorize_url.as_str()),
        ("token", endpoints.token_url.as_str()),
        ("xbl", endpoints.xbl_url.as_str()),
        ("xsts", endpoints.xsts_url.as_str()),
        ("mc_login", endpoints.mc_login_url.as_str()),
        ("mc_profile", endpoints.mc_profile_url.as_str()),
        ("mc_entitlements", endpoints.mc_entitlements_url.as_str()),
    ] {
        let resp = http.get(url).send().unwrap_or_else(|e| panic!("{name} endpoint unreachable: {e}"));
        let status = resp.status().as_u16();
        println!("REAL endpoint {name:<16} HTTP {status}  {url}");
        assert!(status < 500, "{name} returned server error HTTP {status}");
    }

    // 2. Real token endpoint with a syntactically valid but unregistered UUID client id.
    //    Microsoft must answer with an OAuth error (AADSTS700016) which our client parses.
    let dummy_client_id = "00000000-0000-0000-0000-000000000000";
    let client = AuthClient::new(dummy_client_id, AuthEndpoints::default()).unwrap();
    let pkce = Pkce::generate();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let err = rt
        .block_on(client.exchange_code("not-a-real-code", "http://127.0.0.1:1/callback", &pkce.verifier))
        .expect_err("unregistered client id must be rejected by real Microsoft endpoint");
    let text = err.to_string();
    println!("REAL token endpoint error: {text}");
    assert!(
        text.contains("AADSTS") || text.to_lowercase().contains("invalid_client") || text.contains("invalid_grant"),
        "unexpected real token endpoint error: {text}"
    );
    // The error must never contain our dummy verifier/code echoed as a token.
    assert!(!text.contains("not-a-real-code"));

    // 3. Real Xbox Live endpoint rejects an invalid RPS ticket with 401 (not a network/mock error).
    let xbl = http
        .post(&endpoints.xbl_url)
        .header("x-xbl-contract-version", "1")
        .header("Accept", "application/json")
        .json(&json!({
            "Properties": {"AuthMethod": "RPS", "SiteName": "user.auth.xboxlive.com", "RpsTicket": "d=invalid-ticket"},
            "RelyingParty": "http://auth.xboxlive.com",
            "TokenType": "JWT"
        }))
        .send()
        .unwrap();
    println!("REAL Xbox Live endpoint with invalid ticket: HTTP {}", xbl.status().as_u16());
    assert_eq!(xbl.status().as_u16(), 401, "Xbox Live should reject an invalid RPS ticket");

    // 4. Real Minecraft login endpoint rejects a garbage identity token (4xx, not 5xx).
    let mc = http
        .post(&endpoints.mc_login_url)
        .json(&json!({"identityToken": "XBL3.0 x=invalid;invalid"}))
        .send()
        .unwrap();
    println!("REAL Minecraft login endpoint with invalid token: HTTP {}", mc.status().as_u16());
    assert!(mc.status().is_client_error(), "Minecraft login should reject an invalid identity token");

    // 5. Real Minecraft profile endpoint without a bearer token returns 401.
    let prof = http.get(&endpoints.mc_profile_url).send().unwrap();
    println!("REAL Minecraft profile endpoint without auth: HTTP {}", prof.status().as_u16());
    assert_eq!(prof.status().as_u16(), 401);
}
