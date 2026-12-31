# HORIZON – Microsoft Authentication (A16)

HORIZON signs in to Minecraft: Java Edition with the owner's Microsoft account using
OAuth 2.0 Authorization Code + PKCE as a **public client** (no client secret) and the
official Microsoft → Xbox Live → XSTS → Minecraft Services chain.

## 1. Flow and endpoints

| Step | Endpoint (default) | Purpose |
|---|---|---|
| 1 | `https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize` | Browser sign-in, `response_type=code`, `code_challenge_method=S256`, `state` |
| 2 | `https://login.microsoftonline.com/consumers/oauth2/v2.0/token` | Exchange authorization code (+ PKCE verifier) for MS tokens; refresh tokens |
| 3 | `https://user.auth.xboxlive.com/user/authenticate` | MS access token → Xbox Live token (`RPS`, `d=<token>`) |
| 4 | `https://xsts.auth.xboxlive.com/xsts/authorize` | Xbox Live token → XSTS token + `uhs` + `xid` (XUID) |
| 5 | `https://api.minecraftservices.com/authentication/login_with_xbox` | XSTS token → Minecraft access token |
| 6 | `https://api.minecraftservices.com/minecraft/profile` | Minecraft profile (UUID, name); 404 = account does not own Java Edition |
| 7 | `https://api.minecraftservices.com/entitlements/mcstore` | Ownership confirmation (`items` list); 401/403 fails loudly, 404 is reported as "not confirmed" |

Scope: `XboxLive.signin offline_access` (offline_access yields the refresh token).
Redirect URI: `http://localhost:<ephemeral-port>/callback`, callback server bound to
`127.0.0.1` only. Microsoft Entra ID ignores the port for `localhost` redirect URIs
(RFC 8252), so the operator registers `http://localhost/callback` once.

Endpoints can be overridden for tests/mirrors with `auth.endpoints.*` in the config
(`authorize_url`, `token_url`, `xbl_url`, `xsts_url`, `mc_login_url`, `mc_profile_url`,
`mc_entitlements_url`). Non-loopback overrides must be HTTPS. Defaults are always the
real Microsoft/Xbox/Minecraft services.

## 2. What the operator must provide

HORIZON does **not** embed, copy or guess any other launcher's client id. To log in with
a real Microsoft account, the operator registers their own public client application in
Microsoft Entra ID (Azure portal → Microsoft Entra ID → App registrations → New
registration):

1. **Name**: any (e.g. `HORIZON CLI`).
2. **Supported account types**: personal Microsoft accounts — select
   **"Personal Microsoft accounts only"** (or "Accounts in any organizational directory
   and personal Microsoft accounts"). HORIZON uses the `/consumers` authority.
   Do **not** use "Accounts in this organizational directory only": the `/consumers`
   endpoint rejects work/school-only apps.
3. **Redirect URI**: platform **"Mobile and desktop applications"**, value
   **`http://localhost/callback`**. Do not add a client secret or certificate; this is a
   public client with PKCE. (`http://127.0.0.1/...` would require editing the app
   manifest's `replyUrlsWithType`; `localhost` works directly in the portal and matches
   any ephemeral port.)
4. **API permissions**: the default Microsoft Graph `User.Read` (delegated) is sufficient;
   no additional Graph permissions are required. The Xbox/Minecraft scopes are requested
   dynamically by HORIZON (`XboxLive.signin offline_access`).
5. **Allow public client flows**: set **Yes** (Authentication → Advanced settings →
   "Allow public client flows"; manifest `"allowPublicClient": true`). Together with the
   "Mobile and desktop applications" redirect URI type (`Installed`) this makes the token
   endpoint accept the public-client PKCE exchange without a client secret. Without it
   Azure may answer the token request with `AADSTS70002: The provided request must include
   a 'client_secret' input parameter`. Do not create a client secret.
6. **Provide the Application (client) ID** (a GUID, public information — never a secret):

   ```bash
   horizon config set auth.client_id <APPLICATION-CLIENT-ID>
   # or per shell:
   export HORIZON_MS_CLIENT_ID=<APPLICATION-CLIENT-ID>
   # or per login:
   horizon auth login --client-id <APPLICATION-CLIENT-ID>
   ```

7. **Microsoft account** that owns Minecraft: Java Edition (with an Xbox profile; a
   profile can be created at xbox.com). The account must not be an Xbox child account
   unless it is managed in a Microsoft family.

> **Mojang API allow-list (since 2023, enforced for new apps):** Mojang reviews and
> manually allow-lists third-party applications that use the Java Edition game service
> APIs (`https://aka.ms/AppRegInfo` → "Java Edition Game Service API Review or
> Application Process"). Existing launchers/websites stay allowed, but a **new Azure app
> registration** gets HTTP 403 `Invalid app registration, see https://aka.ms/AppRegInfo`
> from `authentication/login_with_xbox` until it is approved. Submit the application for
> review at `https://aka.ms/mce-reviewappid`. HORIZON reports this case explicitly and
> cannot bypass it. Until the app is allow-listed, real login stops after Xbox/XSTS and
> only the synthetic QA session works for offline singleplayer.

Never put a client secret, password, or access/refresh token into the repository, shell
history, issue tracker or logs. `auth check` prints only the public client id, endpoint
URLs and token metadata.

## 3. Operator readiness check

```bash
horizon auth check            # human readable, probes endpoint reachability (HTTP GET)
horizon auth check --offline  # no network
horizon --json auth check     # machine readable
```

It reports:

- whether a client id is configured, its source (`env HORIZON_MS_CLIENT_ID` or
  `config auth.client_id`), whether it is valid (`validate_client_id`: non-empty single
  printable token, ≤128 chars) and the public value;
- the endpoints in use (defaults or custom override), redirect URI, scope, PKCE mode,
  token storage backend (Secret Service via `secret-tool` or encrypted fallback file);
- stored session metadata only (profile game name, UUID, Minecraft token expiry,
  `entitlements_ok`, `xuid`, refresh-token-present flag) — never the tokens themselves;
- endpoint connectivity: `authorize`/`token` normally HTTP 200, `xbl`/`xsts` HTTP 405 on
  GET (POST-only), `mc_login` HTTP 401/403, `mc_profile`/`mc_entitlements` HTTP 401 —
  any status `< 500` proves the real endpoint is reachable.

`ready_for_login` is `true` only when a valid client id is configured. If it is not,
`auth check` prints step-by-step operator instructions.

## 4. Commands

```bash
horizon auth login [--client-id <GUID>] [--timeout 300] [--open]
horizon auth status
horizon auth refresh
horizon auth logout
horizon auth check [--offline]
```

`auth login` prints the authorization URL, optionally opens it with `xdg-open`, receives
the loopback callback, validates `state`, exchanges the code with the PKCE verifier, runs
the Xbox/XSTS/Minecraft chain and stores the session. `launch` automatically refreshes an
expired Minecraft token (within 60 s of expiry) through the full chain before starting the
game.

Token storage:

- Secret Service via `secret-tool` (`service=horizon account=microsoft-refresh`) when
  available and not disabled;
- otherwise an encrypted fallback file `auth-tokens.enc` (XChaCha20-Poly1305, key derived
  from the keystore purpose `auth:tokens`, mode 0600). The fallback is never plaintext.

## 5. Error catalogue

| Symptom | Meaning / action |
|---|---|
| `Microsoft OAuth client id is not configured` / `auth check` says not configured | Register the app and set `auth.client_id` / `HORIZON_MS_CLIENT_ID` |
| `AADSTS70002` "must include a 'client_secret' input parameter" | App is treated as a confidential (Web) client: put `http://localhost/callback` under "Mobile and desktop applications" (remove any "Web" platform), enable "Allow public client flows" = Yes (`"allowPublicClient": true`); no secret is used |
| `AADSTS700016` / `invalid_client` | Client id is not registered in the tenant/authority (wrong id or wrong account type) |
| `AADSTS50011` / redirect URI mismatch | Register **`http://localhost/callback`** under "Mobile and desktop applications" |
| `AADSTS7000012` "grant was obtained for a different tenant" | App is not enabled for personal Microsoft accounts (`/consumers` authority); fix supported account types |
| XSTS `XErr 2148916233` | Microsoft account has no Xbox profile — create one at xbox.com |
| XSTS `XErr 2148916235` | Xbox Live is not available in this account's country/region |
| XSTS `XErr 2148916236` / `2148916237` | Adult verification required |
| XSTS `XErr 2148916238` | Child account — add it to a Microsoft family |
| XSTS `XErr 2148916227` | Xbox account suspended |
| `Minecraft Services login failed (HTTP 403 Forbidden): Invalid app registration, see https://aka.ms/AppRegInfo` (after successful Microsoft + Xbox + XSTS login) | The Azure app registration is not on Mojang's allow list for the Java Edition game service APIs. New third-party apps must request access at `https://aka.ms/mce-reviewappid` (Mojang review). Until approved, Minecraft Services rejects the login; this is Mojang policy, not an account or HORIZON error |
| `Minecraft Services login failed (HTTP 403 Forbidden)` without "Invalid app registration" (after successful Microsoft + Xbox + XSTS login) | Minecraft Services rejected this account: usually the Microsoft account does not own Minecraft: Java Edition (possibly the game is on a different Microsoft account — use the account picker), or the Xbox account is restricted. Verify ownership by signing in at minecraft.net or the official launcher with the same account |
| `does not own Minecraft: Java Edition (profile not found)` | The signed-in account has no Java Edition profile |
| `Minecraft entitlements request was not authorized (HTTP 401/403)` | Session token invalid — run `horizon auth refresh` / `auth login` |
| `Minecraft Java entitlements: not confirmed by entitlements endpoint` | Profile exists but the entitlements endpoint did not confirm ownership (non-401/403 failure) |

## 6. Verification status (honest)

- **Tested against a local mock** (`tests/integration/auth_flow.rs`): complete PKCE
  login, state validation, error callback, timeout, code/PKCE rejection, XUID extraction
  from XSTS `DisplayClaims.xui[0].xid`, refresh chain, entitlements 401 failure,
  encrypted token storage, client id validation, default endpoint constants.
- **Tested against the real endpoints without credentials**
  (`tests/integration/real_auth_probe.rs`, `#[ignore]`): all seven real endpoints
  reachable; real token endpoint returns a parsed OAuth error (`invalid_grant` /
  `AADSTS...`) for an unregistered client id; real Xbox Live rejects an invalid RPS ticket
  with 401; real Minecraft login rejects a garbage identity token with 401; real profile
  endpoint without a bearer token returns 401.
- **Not executed**: a real interactive sign-in with an operator Client ID and a real
  Microsoft account owning Minecraft: Java Edition. No such Client ID exists in the test
  environment and none was copied from another launcher. See `KNOWN_ISSUES.md`.
