//! QA utility (ignored by default): seed a non-production session token into the
//! HORIZON_HOME environment so a real Minecraft client can be launched for
//! compatibility validation without a real Microsoft login.
//!
//!   HORIZON_HOME=/tmp/... HORIZON_DISABLE_SECRET_SERVICE=1 \
//!     cargo test -p horizon-tests --test real_env_seed -- --ignored --nocapture
//!
//! The synthetic profile UUID is the offline UUID of "HorizonDev"
//! (`UUID.nameUUIDFromBytes("OfflinePlayer:HorizonDev")`). Do NOT use a UUID
//! that belongs to a real Mojang account (the earlier fixture used
//! 069a79f4-... = Notch): the vanilla client resolves the profile by UUID via
//! the Mojang session server, and when the resolved profile name differs from
//! `--username`, the integrated server's `isSingleplayerOwner` check fails and
//! vanilla Minecraft 1.21.11 never finishes quitting a singleplayer world
//! ("Saving world" stays on screen forever). A random/offline UUID has no
//! Mojang profile, so the client falls back to the supplied username.

use horizon_auth::{McProfile, StoredTokens, TokenStore};
use horizon_core::config::HorizonPaths;
use horizon_core::time::now_unix;
use horizon_crypto::keystore::KeyStore;

#[test]
#[ignore]
fn seed_dev_session_for_real_launch() {
    let paths = HorizonPaths::discover().unwrap();
    let mut ks = KeyStore::open(&paths).unwrap();
    let tokens = StoredTokens {
        refresh_token: "dev-refresh-token".into(),
        mc_access_token: "dev-mc-access-token".into(),
        mc_expires_at: now_unix() + 86400 * 30,
        profile: McProfile {
            id: "b293e5578df0393f81caf06a69f99b77".into(),
            name: "HorizonDev".into(),
        },
        xuid: None,
        entitlements_ok: true,
        updated_at: now_unix(),
    };
    let storage = TokenStore::new(&paths).save(&mut ks, &tokens).unwrap();
    println!("seeded dev session ({storage}) under {}", paths.registry_dir().display());
}
