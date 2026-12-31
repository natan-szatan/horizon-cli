# HORIZON CLI – Raport postępów (A0–A17)

Każdy etap zawiera: wykonane zadania, zmienione pliki, wyniki kompilacji, wyniki testów,
wykryte problemy, pozostałe zadania i status.

---

## A0 – Audyt środowiska i architektury — ZAKOŃCZONY

**Zadania:** audyt systemu (Nobara 44 / Fedora 44, kernel 7.3.8, x86_64, 4 CPU, 15 GiB RAM,
btrfs + exFAT + tmpfs), narzędzi, FUSE, systemd user, Secret Service, sieci i API (Mojang,
Fabric Meta, Modrinth, Adoptium); instalacja lokalna Rust 1.101.0; dokumenty
`docs/AUDIT.md`, `docs/ARCHITECTURE.md`, `docs/STORAGE.md`; fundamenty kodu i prototyp.

**Pliki:** `Cargo.toml`, `crates/{core,crypto,registry,storage,filesystem}/**`,
`tests/common/mod.rs`, `tests/storage/{distributed_instance,vfs}.rs`, `docs/{AUDIT,ARCHITECTURE,STORAGE}.md`.

**Kompilacja:** OK. **Testy:** 7/7 (magazyny rozproszone, HENC, COW, relokacja, rebuild,
FUSE, tryb zgodności, odzyskiwanie).

**Problemy:** exFAT w katalogu roboczym → target poza exFAT, testy w `/tmp`; brak Javy
systemowej → JRE do magazynu `runtime`; brak nagłówków FUSE3 → czysty Rust `fuser`.

**Status:** zakończony.

---

## A1 – CLI Core — ZAKOŃCZONY

**Zadania:** workspace z 22 crate'ami, binarne `horizon` (clap) i `horizon-license-server`,
globalny `--json`, kody wyjścia, konfiguracja (`config get/set/list`), `status`, `doctor`.

**Pliki:** `crates/cli/**`, `crates/core/**`, `docs/COMMANDS.md`.

**Kompilacja:** OK. **Testy:** `cli_e2e` (status, config, doctor, kody wyjścia), testy
jednostkowe.

**Problemy:** brak. **Status:** zakończony.

---

## A2 – Distributed Storage — ZAKOŃCZONY

**Zadania:** 12 niezależnych magazynów na instancję w osobnych bazowych katalogach per
rodzaj; rejestr SQLite WAL (transakcje, blokady lease, journal, audyt); `storage
locations/verify/relocate/rebuild-index/recover/gc`; ObjectStore z COW; szyfrowane
magazyny `worlds/logs/backups` z osobnymi kluczami.

**Pliki:** `crates/registry/**`, `crates/storage/**`.

**Kompilacja:** OK. **Testy:** `distributed_instance` (4), `archive_security::registry_*`,
`modpack_roundtrip` (backup/restore/clone), `cli_e2e` (`storage verify`, orphan cleanup).

**Problemy:** naprawiono sprawdzanie nagłówka HENC (tag liczony poprawnie), dziury w
plikach HENC (odczyt zer), znikanie łańcucha zapisu przez symlink w `remove_dir_all`.

**Status:** zakończony.

---

## A3 – Virtual Filesystem — ZAKOŃCZONY

**Zadania:** FUSE3 (`fuser`, czysty Rust) z mapowaniem logicznego katalogu gry na
niezależne magazyny; przezroczyste szyfrowanie `saves/` i `logs/`; COW dla
`libraries/`/`assets/`; ukrywanie `.horizon`; wykrywanie logów tworzonych przez grę/mody;
symlinki, flock, rename z EXDEV; tryb zgodności (symlinki + efemeryczny staging +
sync-back + stan `.horizon-compat.json` + odzyskiwanie); komendy `vfs list/status/unmount/recover`.

**Pliki:** `crates/filesystem/**`, `crates/cli/src/cmd_launch.rs`.

**Kompilacja:** OK. **Testy:** `vfs` (3, realny montaż FUSE), `cli_e2e` (FUSE + compat +
staging + sync-back + sprzątanie po zabitym supervisorze).

**Problemy:** naprawiono odczyt rozmiaru pliku HENC w `plain_size_from_path`; filtr
`.horizon` w walkerze trybu zgodności; znaleziono i naprawiono wyciek świeżych logów do
manifestu (flusher HLOG + końcowe odświeżenie manifestów).

**Status:** zakończony.

---

## A4 – Minecraft Engine — ZAKOŃCZONY

**Zadania:** manifest v2 + cache ETag, version JSON (camelCase), reguły platformowe i
features, biblioteki (nowoczesne, Fabric-style, legacy natives/classifiers + ekstrakcja z
`extract.exclude`), assety (objects, virtual, map_to_resources), JRE Adoptium z weryfikacją
SHA-256 i `java -version`, Log4j2 tylko konsola, budowa komendy startowej z redakcją,
`minecraft versions/info/install`.

**Pliki:** `crates/downloader/**`, `crates/minecraft/**`, `crates/cli/src/cmd_content.rs`.

**Kompilacja:** OK. **Testy:** `mock_install` (2), `mods_compat`, `cli_e2e`; dodatkowo
realne API Mojang (patrz A15).

**Problemy:** naprawiono brak `rename_all = "camelCase"` w strukturach version JSON
(realne JSON-y używają camelCase); mapowanie SHA-1 assetów → SHA-256 obiektów puli dla
kopii virtual/map_to_resources; wybór Javy 25 dla 26.x i 21 dla 1.21.x.

**Status:** zakończony.

---

## A5 – Fabric Engine — ZAKOŃCZONY

**Zadania:** Fabric Meta v2 (lista loaderów dla wersji MC, wybór `latest`/konkretny,
walidacja braku wsparcia), profil + biblioteki do magazynów `fabric`/`libraries`,
`fabric versions`, `fabric install` (globalny cache profilu+bibliotek w puli obiektów lub
instalacja do instancji).

**Pliki:** `crates/fabric/**`, `crates/cli/src/cmd_content.rs`, `crates/instances/src/install.rs`.

**Kompilacja:** OK. **Testy:** `mock_install`, `modpack_roundtrip`, `cli_e2e`, `mods_compat`;
realne Fabric Meta w A15.

**Status:** zakończony.

---

## A6 – Instance Manager — ZAKOŃCZONY

**Zadania:** create (atomowy z rollbackiem), list/info/set, clone (nowe magazyny i klucze,
ponowne szyfrowanie, re-key HLOG), delete (potwierdzenie + blokada aktywnej sesji),
migrate, backup (HENC w magazynie backups), restore (atomowa podmiana, re-key HLOG,
przepisanie snapshotów), plan startu (weryfikacja magazynów, JRE, Fabric, Log4j).

**Pliki:** `crates/instances/**`, `crates/cli/src/cmd_instance.rs`.

**Kompilacja:** OK. **Testy:** `modpack_roundtrip` (clone/backup/restore/replace),
`cli_e2e`, `storage` tests.

**Status:** zakończony.

---

## A7 – MRPack Engine — ZAKOŃCZONY

**Zadania:** import/eksport `.mrpack` zgodny z Modrinth; walidacja struktury, indeksu,
ścieżek (Zip Slip, absolutne, backslash, NUL, `.`), symlinków, duplikatów, rozmiarów,
hashy SHA-1+SHA-512, dozwolonych URL (HTTPS/loopback), dozwolonych loaderów; pobieranie
równoległe, dystrybucja do niezależnych magazynów, overrides → client-overrides
(pierwszeństwo), wpisy `client: unsupported` pomijane, raport zależności, rollback;
eksport bez logów, światów (domyślnie), kluczy, tokenów i metadanych wewnętrznych.

**Pliki:** `crates/modpack/**`, `crates/cli/src/cmd_content.rs` (`modpack`).

**Kompilacja:** OK. **Testy:** `archive_security::mrpack_*` (10+ przypadków złych
archiwów), `modpack_roundtrip`, `mods_compat::large_modpack...` (30 modów, eksport i
ponowny import).

**Problemy:** naprawiono odczyt indeksu przez `by_index_raw` (skompresowane bajty);
eksport umieszcza overrides w `overrides/` (wymóg formatu).

**Status:** zakończony.

---

## A8 – Mod Manager — ZAKOŃCZONY

**Zadania:** parser `fabric.mod.json`, predykaty wersji Fabric (porównywanie, zakresy,
`~`, `^`, wildcardy, `||`, spacje, operator+spacja), sprawdzanie zależności/konfliktów/
duplikatów, instalacja lokalna/Modrinth/CurseForge z weryfikacją hash, enable/disable
(`.jar.disabled`), remove, update z Modrinth, search, info; integracja CurseForge przez
oficjalne API z kluczem i obsługą opt-out.

**Pliki:** `crates/mods/**`, `crates/cli/src/cmd_content.rs` (`mod`).

**Kompilacja:** OK. **Testy:** `mods_compat` (3 testy: predykaty, reprezentatywne mody,
duży modpack), `modpack_roundtrip`, `cli_e2e` (pośrednio).

**Status:** zakończony.

---

## A9 – Microsoft Authentication — ZAKOŃCZONY (mock; realny login wymaga Client ID operatora)

**Zadania:** OAuth2 Authorization Code + PKCE (S256), walidacja `state`, serwer pętli
zwrotnej 127.0.0.1, wymiana kodu (bez sekretu), Xbox Live, XSTS (komunikaty błędów XErr),
Minecraft Services login, profil, entitlements, odświeżanie sesji; przechowywanie w
Secret Service (`secret-tool`) z zaszyfrowanym fallbackiem 0600, czyszczenie, brak
tokenów w logach; komendy `auth login/status/refresh/logout`.

**Pliki:** `crates/auth/**`, `crates/cli/src/cmd_system.rs` (`auth`), `cmd_launch.rs`.

**Kompilacja:** OK. **Testy:** `auth_flow` (3 testy na lokalnym mocku wszystkich
endpointów, weryfikacja PKCE przez mock, złe state, błąd zgody, timeout, zły kod,
odświeżanie, fallback szyfrowany, tamper, błędy własności/XSTS), `cli_e2e` (`auth status`).

**Problemy:** brak Client ID w środowisku – nie wpisano żadnego na stałe; realny login nie
został wykonany (wymaga publicznego Client ID operatora Azure). **Pozostałe:** test z
prawdziwym kontem Microsoft po stronie operatora.

**Status:** zakończony funkcjonalnie.

---

## A10 – Encrypted Logging (HLOG) + Diagnostics — ZAKOŃCZONY

**Zadania:** format HLOG (nagłówek + opakowany klucz + bloki zstd + XChaCha20-Poly1305,
AAD, rotacja, limity, wykrywanie uszkodzeń i resynchronizacja), tryb hasłowy Argon2id,
`logs list/analyze/decode/export/redact/ai-export`; reguły analizy (OOM, Javy, zależności
modów, Mixin, grafika, auth, sieć, uszkodzone JAR-y, braki plików), redaktor, eksport AI z
wymogą `--consent`, redakcją i audytem.

**Pliki:** `crates/logging/**`, `crates/diagnostics/**`, `crates/cli/src/cmd_system.rs` (`logs`).

**Kompilacja:** OK. **Testy:** `crypto_hlog` (7), `cli_e2e` (pełny cykl logów + AI export).

**Status:** zakończony.

---

## A11 – Detached Process Supervisor — ZAKOŃCZONY

**Zadania:** odłączony supervisor (`setsid`, stdio `/dev/null`, własna sesja), gniazdo
Unix 0600, protokół JSON-lines, przechwytywanie stdout/stderr do HLOG z redakcją i
strumieniowaniem live, attach `--from-start`, stop (SIGTERM → SIGKILL po 10 s, `--force`),
weryfikacja tożsamości procesu (PID + `/proc/<pid>/stat` starttime), rejestr sesji,
wykrywanie sierot po awarii supervisora, `process list/status/attach/stop/logs/recover`,
`sessions` w rejestrze, czyszczenie osieroconych montoważy/obszarów roboczych.

**Pliki:** `crates/ipc/**`, `crates/supervisor/**`, `crates/cli/src/cmd_launch.rs`.

**Kompilacja:** OK. **Testy:** `cli_e2e`: launch `--detach`, list/status, attach live z
redakcją tokenu, graceful stop, SIGKILL supervisora → `orphaned` → `process stop --force`
+ odmontowanie FUSE, `process recover`; `modpack_roundtrip` itd.

**Status:** zakończony.

---

## A12 – Commercial Licensing — ZAKOŃCZONY

**Zadania:** klient (tokeny Ed25519, device id, aktywacja/walidacja/odnowienie/
dezaktywacja, okres offline, wymuszanie TLS 1.3, bramka `launch` z kodem wyjścia 3);
osobny backend `horizon-license-server` (SQLite, limity urządzeń, dezaktywacja, odwołanie,
odnawianie, webhook płatności HMAC-SHA256 z idempotencją, podpisywanie manifestów
aktualizacji, keygen/issue/revoke/list/devices/public-key).

**Pliki:** `crates/licensing/**`, `crates/license-server/**`, `crates/cli/src/cmd_system.rs` (`license`).

**Kompilacja:** OK. **Testy:** `licensing_update` (3: pełny przepływ z limitem urządzeń,
okresem offline, dezaktywacją, odwołaniem, tamper; webhook; aktualizacje), `cli_e2e`.

**Status:** zakończony (płatności: interfejs webhook udokumentowany, bez fałszywego dostawcy).

---

## A13 – Security Testing — ZAKOŃCZONY

**Zadania/testy:** `tests/security/crypto_hlog.rs` (7), `tests/security/archive_security.rs`
(6), testy w `modpack_roundtrip`, `licensing_update`, `auth_flow`. Pokrycie checklisty:
Zip Slip, path traversal, symlink attacks, race/locking, manipulacja manifestem, podmiana
biblioteki/hashy, niepoprawny podpis, niepoprawny token, utrata klucza, przerwanie
transakcji, tamper HENC/HLOG, uprawnienia 0600.

**Status:** zakończony.

---

## A14 – Packaging — ZAKOŃCZONY (Flatpak: manifest gotowy, bundel niezbudowany lokalnie)

**Zadania:** `packaging/rpm/horizon.spec` + `build_rpm.sh`, `packaging/deb/build_deb.sh`
(dpkg-deb lub ar+tar), `packaging/appimage/build_appimage.sh` (+ ikona PNG generowana
stdlib), `packaging/flatpak/org.horizon.Horizon.json` + `build_flatpak.sh`,
`packaging/README.md`, `scripts/build-release.sh`.

**Wyniki:** patrz sekcja „A15 – wyniki końcowe” (RPM/DEB/AppImage zbudowane; Flatpak
wymaga `flatpak-builder` + SDK, których nie ma na hoście audytu).

**Status:** zakończony w zakresie dostępnych narzędzi.

---

## A15 – Final Audit — ZAKOŃCZONY (z udokumentowanymi ograniczeniami)

### Kompilacja i testy
- `cargo build --release -p horizon-cli -p horizon-license-server`: OK; `horizon` 22 MB,
  `horizon-license-server` 4,9 MB.
- `./scripts/run-tests.sh` (buduje CLI + `cargo test --workspace -- --test-threads=1`):
  **36 testów zaliczonych, 0 niezaliczonych, 1 ignorowany** (narzędzie QA
  `real_env_seed`). W tym 34 testy integracyjne/bezpieczeństwa/kompatybilności:
  `archive_security` 6, `auth_flow` 3, `cli_e2e` 1, `crypto_hlog` 7,
  `distributed_instance` 4, `licensing_update` 3, `mock_install` 2,
  `modpack_roundtrip` 1, `mods_compat` 3, `vfs` 4 + 2 testy jednostkowe crypto.

### Realna instalacja i uruchomienie Minecraft (weryfikacja A4/A5/A6/A11/A15)
- `horizon instance create real --minecraft 1.21.11 --loader fabric --loader-version latest --ram 2048`
  na wydaniu release: pobrano z oficjalnych API Mojang manifest, version JSON, 107
  bibliotek, client JAR (31 MB), asset index `29` i 4593 obiektów assetów (~455 MB),
  profil Fabric Loader 0.20.1 i 7 bibliotek Fabric; czas 2 min 33 s; `storage verify`
  12/12 ok (543 MB na tmpfs dzięki hardlinkom puli obiektów).
- `horizon launch real --dry-run --fuse`: pobrano i zweryfikowano JRE 21.0.13.1 z
  Adoptium (SHA-256, `java -version`), zbudowano komendę z 70 pozycjami classpath,
  token dostępu zamaskowany (`<redacted>`).
- `horizon launch real --detach --fuse`: **gra uruchomiła się realnie** przez FUSE VFS.
  HLOG zawiera m.in.: `Loading Minecraft 1.21.11 with Fabric Loader 0.20.1`,
  `Setting user: HorizonDev`, `Backend library: LWJGL version 3.3.3-snapshot`,
  `Reloading ResourceManager: vanilla`, `Sound engine started`, utworzenie atlasów
  tekstur (`blocks`, `gui`, `items`, ...). `options.txt` i `downloads/` trafiły do
  magazynu `metadata/root`; `logs/observed/` pozostał pusty (Log4j2 nie utworzył
  `latest.log`, mimo że Fabric/Minecraft mogłyby go wygenerować bez konfiguracji HORIZON).
- Token deweloperski (QA, nie prawdziwe konto Microsoft) spowodował oczekiwane błędy
  401 `Failed to fetch user properties` i Realms; w komunikacie Realms token w HLOG
  został zamaskowany (`Failed to parse into SignedJWT: <redacted>`). HLOG surowy nie
  zawiera tokenu; `logs analyze` wykrył wyłącznie te dwa oczekiwane problemy.
- `horizon process stop <session>`: graceful stop (SIGTERM), kod 143, FUSE odmontowany,
  `storage verify` 12/12 ok.

### Błędy wykryte i naprawione podczas realnej walidacji
1. **FUSE `rename` gubił inode przenoszonego pliku** – handler usuwał wpisy inode dla
   starej ścieżki; jądro zachowuje ten sam numer inode po `rename`, więc
   `getattr(ino)` zwracało ENOENT i np. `ZipFileSystem` Fabric nie widział
   przeniesionego pliku (błąd remapowania `client-intermediary.jar.tmp`). Naprawiono:
   przenoszenie mapowań inode (także poddrzew) na nową ścieżkę logiczną + brak
   tworzenia „duchowych" inode przy nieudanym lookupie; dodano test regresyjny
   `rename_over_previously_missing_target_is_immediately_visible`.
2. **Zombie liczone jako żywe procesy** – `kill(pid, 0)` zwraca 0 dla zombie;
   `proc_alive` sprawdza teraz stan z `/proc/<pid>/stat` (Z/X = martwy). Naprawia
   wykrywanie sierot, `process list/stop/recover`.
3. **Start po awarii supervisora na nieświeżych manifestach** – `launch` wykonuje
   najpierw odzyskanie sesji (`recover_sessions`), odświeżenie manifestów i odmawia
   drugiej równoległej sesji na tej samej instancji (running/orphaned).
4. **Opóźnione bloki HLOG** – dodano flusher (120 ms) w supervisorze; manifest
   magazynu `logs` jest odświeżany po końcowym flushu HLOG (wcześniej ostatnie wpisy
   unieważniały hash pliku HLOG).
5. **Losowy `master.key` zaczynający/kończący się białym znakiem** – `parse_key_file`
   przycinał bajty przed sprawdzeniem długości 32 (flaky test); teraz najpierw
   sprawdzana jest dokładna długość 32.
6. **Generator kluczy licencyjnych** – miał niską entropię wzorca; teraz 16 świeżych
   losowych bajtów → 16 znaków w 4 grupach.
7. **Synchronizyczna notyfikacja FUSE w `rename`** – powodowała zakleszczenie jądra
   (lock katalogu rodzica); usunięta na rzecz poprawnego mapowania inode.

### Pakiety (A14 – wyniki)
- **RPM**: `dist/horizon-0.1.0-1.fc44.x86_64.rpm` (7,5 MB), zbudowany `rpmbuild`,
  zweryfikowany `rpm -qip/-qlp`; zawiera oba binaria i dokumentację.
- **DEB**: `dist/horizon_0.1.0_amd64.deb` (10,3 MB), zbudowany bez `dpkg-deb`
  (ar + tar.gz), zweryfikowany przez `ar t` i podgląd `control`/`data.tar.gz`.
- **AppImage**: `dist/HORIZON-0.1.0-x86_64.AppImage` (10,3 MB), zbudowany realnym
  `appimagetool`; `./dist/HORIZON-0.1.0-x86_64.AppImage --version` → `horizon 0.1.0`.
- **Flatpak**: manifest i skrypt gotowe; `flatpak-builder` oraz SDK
  `org.freedesktop.Sdk//24.08` nie są zainstalowane na hoście audytu – bundla nie
  zbudowano (patrz KNOWN_ISSUES.md).
- Artefakty pośrednie w `packaging/` (`.build`, `.cache`) usunięte po zbudowaniu.

### Lista kryteriów ukończenia (sekcja 19 specyfikacji) – stan uczciwy
- [x] CLI działa natywnie na Linux (zweryfikowane: Nobara 44; inne dystrybucje pozostają nieprzetestowane).
- [ ] Można zalogować konto Microsoft – **przepływ w pełni zaimplementowany i przetestowany na lokalnym mocku wszystkich endpointów (PKCE, state, refresh, tokeny); realny login z prawdziwym kontem nie został wykonany, bo wymaga publicznego Client ID operatora Azure.**
- [x] Można pobrać Minecraft (realnie: 1.21.11; silnik obsługuje wszystkie wersje z manifestu, przetestowany na mockach dla reguł/legacy natives/assetów).
- [x] Można zainstalować Fabric (realnie: Loader 0.20.1 dla 1.21.11).
- [x] Można utworzyć wiele instancji.
- [x] Każda instancja ma niezależne lokalizacje komponentów (12 magazynów).
- [x] Nie istnieje jeden nadrzędny folder zawierający całą instancję.
- [x] Virtual Filesystem poprawnie udostępnia zasoby grze (realny start Minecraft przez FUSE; tryb zgodności przetestowany).
- [x] Można importować `.mrpack`.
- [x] Można eksportować `.mrpack`.
- [x] Można zarządzać modami (lokalnie, Modrinth, CurseForge – API na mockach).
- [x] Można zarządzać shaderami i resource packami.
- [x] Można uruchomić Minecraft z wybranej instancji (realny start 1.21.11 + Fabric; token QA dev, nie prawdziwe konto).
- [x] Można zamknąć terminal bez zamknięcia gry (supervisor w osobnej sesji `setsid`, SIGHUP ignorowany, stdio na `/dev/null`; CLI kończy się, gra działa – test `cli_e2e`).
- [x] Można ponownie podłączyć się do sesji (`process attach --from-start`, `process list/status`).
- [x] HLOG jest szyfrowany.
- [x] Program nie tworzy zwykłych logów w obsługiwanej konfiguracji (realny start: 0 plików w `logs/observed`, Log4j2 bez appenderów plikowych).
- [x] System licencji jest zaimplementowany z kompletną, przetestowaną integracją z backendem (serwer + klient HTTP, limity urządzeń, offline, webhook).
- [x] Testy bezpieczeństwa przechodzą.
- [x] Testy integracyjne przechodzą.
- [x] Dokumentacja jest kompletna (`docs/*`, README, PROGRESS, KNOWN_ISSUES, packaging/README).
- [ ] Istnieją gotowe pakiety instalacyjne – **RPM, DEB i AppImage gotowe i zweryfikowane; brakuje bundla Flatpak (manifest gotowy, brak `flatpak-builder`/SDK na hoście).**

### Pozostałe zadania / ryzyka
- Realny login Microsoft z Client ID operatora; CI na Fedora/Debian/Ubuntu/Arch + GNOME/X11.
- Zbudowanie bundla Flatpak w środowisku z `flatpak-builder`.
- Realne testy modów tercjich w uruchomionym kliencie (zestaw reprezentatywny przetestowany syntetycznie; realny start czystego Fabric 1.21.11 potwierdzony).
- Wersje 26.x (Java 25) – kod obsługuje ten model, ale realnie przetestowano instalację/start na 1.21.11.

**Status A15:** zakończony audyt końcowy; lista kryteriów wypełniona uczciwie, dwa punkty otwarte (realny login Microsoft z Client ID, bundel Flatpak).


---

## A16 – Prawdziwe uwierzytelnianie Microsoft — ZAKOŃCZONY (brak Client ID operatora)

**Zadania:** audyt `crates/auth` i `resolve_auth_for_launch`; weryfikacja rzeczywistych
endpointów Microsoft / Xbox Live / XSTS / Minecraft Services; poprawki protokołu; komenda
`horizon auth check`; dokumentacja wymagań operatora (`docs/AUTH.md`); testy mock,
regresyjne i ignorowany test rzeczywistych endpointów.

**Zmienione pliki (A16):**
- `crates/auth/src/lib.rs` – `validate_client_id`; redirect loopback
  `http://localhost:<port>/callback` (zamiast `127.0.0.1`; para host+ścieżka rejestrowalna
  w portalu Azure bez edycji manifestu, port ignorowany przez Microsoft; serwer callback
  nadal słucha tylko na `127.0.0.1`); XUID z XSTS `DisplayClaims.xui[0].xid` (wcześniej
  zawsze `None`); `XErr` liczbowo/tekstowo + komunikaty 2148916235/36/37; entitlements
  401/403 → jawny błąd uwierzytelnienia (zamiast cichego „brak własności”); czytelniejszy
  błąd braku/niepoprawności Client ID.
- `crates/cli/src/cmd_system.rs` – `cmd_auth_check` (tekst + JSON: źródło i walidność
  publicznego Client ID, endpointy, redirect, scope, PKCE, magazyn tokenów, metadane
  sesji bez tokenów, sondy dostępności endpointów, instrukcje operatora); komunikat
  oczekiwania na callback.
- `crates/cli/src/main.rs` – `auth check [--offline]`; `launch --quick-play-singleplayer`
  i `--resolution WxH`; `crates/cli/Cargo.toml` – `reqwest` dla sond.
- `crates/cli/src/cmd_launch.rs` – `resolve_auth_for_launch` jako `async` (`.await`
  zamiast `futures_block_on` w funkcji async), walidacja Client ID; parsowanie i walidacja
  opcji quick play / resolution, przekazanie do planu i specyfikacji supervisora.
- `crates/minecraft/src/launch.rs`, `crates/instances/src/install.rs`,
  `crates/supervisor/src/daemon.rs` – `LaunchOptions`, efektywne flagi funkcji
  (`is_quick_play_singleplayer`, `has_quick_plays_support`, `has_custom_resolution`),
  domyślny `quickPlayPath` w katalogu gry, `build_command_with_options`, pola sesji.
- `tests/common/mock.rs`, `tests/integration/mock_install.rs` – argumenty quick play w
  mocku wersji + test regresyjny (obecność/nieobecność flag i substytucji).
- `tests/integration/auth_flow.rs` – asercje XUID, redirect `localhost`; tryb mocka z
  entitlementami 401 + test błędu; test `client_id_validation_and_endpoint_defaults`
  (walidacja, stałe endpointów, parametry PKCE S256, brak `client_secret`).
- `tests/integration/real_auth_probe.rs` (+ `Cargo.toml [[test]]`) – ignorowany test
  rzeczywistych endpointów bez poświadczeń.
- `tests/integration/cli_e2e.rs` – asercje `auth check --offline` (brak/błędny/poprawny
  Client ID, źródło, publiczna wartość, brak wycieku tokenów).
- `tests/integration/real_env_seed.rs` – syntetyczna sesja QA na UUID offline
  „HorizonDev” (patrz A17).
- `docs/AUTH.md` (nowy), `docs/COMMANDS.md`, `docs/SECURITY.md`, `docs/TESTING.md`,
  `KNOWN_ISSUES.md`, `PROGRESS.md`.

**Wymagane dane operatora (szczegóły w `docs/AUTH.md`):** publiczny Client ID (GUID)
własnej aplikacji w Microsoft Entra ID: typ konta „Personal Microsoft accounts only”
(lub „…and personal Microsoft accounts”), platforma „Mobile and desktop applications”,
Redirect URI `http://localhost/callback`, bez sekretu; konto Microsoft z własnością
Minecraft: Java Edition i profilem Xbox. Client ID przekazywany przez
`horizon config set auth.client_id <GUID>`, `HORIZON_MS_CLIENT_ID` lub
`auth login --client-id`. Nie wymyślono ani nie skopiowano cudzego Client ID; brak
sekretów w repozytorium.

**Wyniki (A16):**
- `auth_flow`: 4/4 – pełny login PKCE na lokalnym mocku (redirect `http://localhost:<port>/callback`),
  state, timeout, błędny kod/PKCE, XUID, refresh, entitlements 401, walidacja Client ID,
  endpointy domyślne i PKCE S256.
- `real_auth_probe` (`--ignored`, sieć rzeczywista): 1/1 – wszystkie 7 endpointów
  odpowiada (authorize 200, token 200, xbl 405 na GET, xsts 405, mc_login 403, profile
  401, entitlements 401); prawdziwy endpoint token dla niezarejestrowanego Client ID
  zwraca parsowany błąd OAuth (`invalid_grant`/`AADSTS…`, kod nie jest echowany);
  Xbox Live odrzuca niepoprawny bilet RPS (401); Minecraft login odrzuca śmieciowy token
  (401); profil bez bearer → 401. To NIE jest login (brak poświadczeń).
- `horizon auth check` (sieć rzeczywista, brak Client ID): 7/7 endpointów OK,
  `ready_for_login=false` z instrukcjami; z `HORIZON_MS_CLIENT_ID` →
  `ready_for_login=true`, źródło `env HORIZON_MS_CLIENT_ID`; brak tokenów w wyjściu.
- `cli_e2e`: asercje `auth check` przechodzą w pełnym zestawie.

**Ograniczenia:** realny interaktywny login kontem Microsoft nie został wykonany – brak
Client ID operatora i konta z Minecraft: Java Edition w środowisku testowym. **Otwarte**
(po stronie operatora).

**Status A16:** zakończony w zakresie możliwym bez danych operatora.

---

## A17 – Prawdziwe modpacki (.mrpack) — ZAKOŃCZONY

**Zadania:** pełny cykl na trzech prawdziwych modpackach z Modrinth (mały ~10, średni ~30,
duży >=100 modów): import, weryfikacja plików, kontrola wersji MC/Fabric, uruchomienie
prawdziwego klienta, rozgrywka przez XTest, zapis świata, zamknięcie gry, eksport świata
i weryfikacja statystyk/NBT, backup, restore (nowa instancja), ponowne uruchomienie,
restore na tę samą nazwę (`--yes`, tylko `fps`), rozmieszczenie plików w 12 magazynach,
operacje FUSE (odczyt, zapis, rename, unlink, mkdir) i ich trwałość po ponownym montażu.

**Środowisko (izolowane od danych użytkownika):**
- `HORIZON_HOME=/tmp/opencode/a17/home` (tmpfs); duże magazyny na pendrive exFAT
  (`/run/media/natan/PENDRIVE/a17-roots/{mods,resourcepacks,shaders,backups}`), reszta
  (assets, libraries, worlds, config, metadata, logs, fabric, runtime) na tmpfs.
- Lokalny serwer licencyjny `127.0.0.1:18788` + licencja QA (`A17 QA`).
- Syntetyczna sesja QA (`tests/integration/real_env_seed.rs`) na UUID offline
  `b293e557-8df0-393f-81ca-f06a69f99b77` / `HorizonDev` (brak realnego loginu Microsoft;
  oczekiwane w logach błędy 401 profilu/Realms). Poprzedni fixture używał UUID Notcha
  (`069a79f4-…`) z inną nazwą gracza — vanilla 1.21.11 pobiera profil po UUID i przy
  niezgodności nazwy nie kończy zamykania świata (zawieszenie na „Saving world”);
  poprawiono fixture (opis w `KNOWN_ISSUES.md` pkt 21).
- JRE: Zulu 21.0.13.1 (`instance set --java`; pobieranie Adoptium z GitHub było zbyt wolne).
- Świat QA: wygenerowany oficjalnym serwerem Mojang 1.21.11 (`seed=4242424242`, 18 s),
  importowany do instancji (`horizon world import`).
- Klient: prawdziwy Minecraft 1.21.11 + Fabric (wersja z packa) na izolowanym Xephyr
  `:7` 854x480 z Mesa llvmpipe (OpenGL 4.6, software rendering, 4 wątki) — celowo nie na
  fizycznym desktopie Wayland, który był w użyciu; wejście XTest, zrzuty/wideo ffmpeg
  x11grab z `:7`, zapis/zamknięcie: menu „Save and Quit to Title” (fps, adrenaline) lub
  zamknięcie okna `WM_DELETE_WINDOW` (vanilla-finest — zmodyfikowane menu pauzy),
  weryfikacja logów „Stopping singleplayer server as player logged out”,
  „All chunks are saved”, kod wyjścia 0.
- Runner QA: `/tmp/opencode/a17/a17_runner.py` (+ `verify_files.py`, `fuse_ops.py`,
  `xdo.py`, `xenv.py`, `nbt.py`, `store_layout.py`), wyniki i dowody:
  `/tmp/opencode/a17/results/`.

**Wyniki packów (każdy: import → verify → launch/graj → zapis/zamknij → eksport →
backup → restore → relaunch → restore tej samej nazwy dla fps):**

| Pack (Modrinth) | MC / Fabric | Mody | Resource/Shadery | Weryfikacja plików | Rozgrywka (statystyki: ticki / cm / skoki) | Backup → restore | Wynik |
|---|---|---|---|---|---|---|---|
| **FPS Modpack 2.9** (`fps`, 9 modów) | 1.21.11 / 0.18.4 | 9 | 0 / 0 (Iris) | zewn. 9/9 SHA-1/512 OK; override 4/9 bez zmian, 5 plików konfiguracji przepisanych przez mody | run1 380 / 1190 / 3 → run2 644 / 1566 / 6 → relaunch po restore 651 / 2249 / 6 | backup 502 MB; digest świata restored == run1; restore `--yes` na tę samą nazwę: digest == run1 | **PASS** |
| **Adrenaline 26.7.0** (`adrenaline`) | 1.21.11 / 0.20.1 | 29 w indeksie → 27 klienckich (2 serwerowe `krypton`, `vmp` pominięte zgodnie z `env.client=unsupported`) | 0 / 0 | zewn. 27/27 OK; override 7/7 bez zmian | run1 391 / 888 / 6 → run2 648 / 957 / 8 → relaunch po restore 641 / 1201 / 8 | backup 534 MB; digest świata restored == run1 | **PASS** |
| **Vanilla Finest 25.4.7** (`vanilla-finest`) | 1.21.11 / 0.19.5 | 170 | 92 resource packi (86 zewn. + 6 zip override, w tym nazwy z `§`), 3 shadery, 23 datapacki | zewn. 277: 276 OK, 1 zastąpiony przez własny auto-updater moda (FlashbackSettings 1.2.0 → 1.2.2), 0 niezgodności hash; override 203/210 bez zmian (7 konfiguracji przepisanych przez mody); 0 problemów zależności | run1 779 / 2824 / 1 → run2 1175 / 3384 / 2 → relaunch po restore 1259 / 4505 / 1 | backup 1,24 GB; digest świata restored == run1 | **PASS** |

Dla każdego packa: 12 niezależnych magazynów, `storage verify` OK po imporcie, run1,
run2, restore i relaunch; FUSE: odczyt modów/konfiguracji/regionów (HENC), mkdir,
zapis+fsync, rename, unlink, zagnieżdżony katalog — sprawdzone w trakcie sesji i po
ponownym montażu oraz po restore; pliki świata (stats JSON, advancements JSON,
playerdata NBT, regiony) zapisane i wyeksportowane.

**Pokrycie wymagań A17:**
- *Zależności:* wykryto i naprawiono fałszywe błędy (zagnieżdżone JAR-y Fabric API/c2me,
  wersje modułów, `mixinextras`, `^`/`~`, metadane builda `+`). Wynik końcowy:
  `vanilla-finest` 0 problemów, `adrenaline` 14 → 1 (poprawka wersji wbudowanych
  zastosowana po imporcie), `fps` 8 (metryka sprzed poprawki; instancja nie była
  reimportowana).
- *Konfiguracje:* pliki z override i utworzone przez mody przy starcie (w
  `vanilla-finest` 204 nowe pliki konfiguracyjne i 7 nadpisanych w miejscu; w `fps` 5
  nadpisanych; w `adrenaline` 7/7 override bez zmian).
- *Resource packi / shadery:* 92 + 3 w `vanilla-finest` (nazwy z `§`/apostrofami
  zachowane po naprawie); EuphoriaPatcher utworzył 2 katalogi z 1268 plikami w magazynie
  shaderów; shadery/resource packi widoczne w katalogu gry.
- *Mody zapisujące pliki:* 45 nowych plików w root/metadata `vanilla-finest` (Xaero
  minimap/world-map, ESM, CrashAssistant, headbrowser, cache C2ME, `.autoupdate`
  FlashbackSettings, `.horizon-quickplay.log`), 204 nowe konfiguracje, przepisywanie
  konfiguracji w miejscu, samoaktualizacja JAR-a FlashbackSettings przez FUSE.
- *Mody z bibliotekami natywnymi:* Simple Voice Chat 1.21.11-2.6.28 (Modrinth
  `uaXPjKjo`, SHA-zweryfikowany) doinstalowany do `fps` po cyklu packa; klient
  zainicjował LAME/Opus/RNNoise/Speex, a `/proc/<pid>/maps` potwierdził załadowanie
  `libopus4j.so`, `liblame4j.so`, `librnnoise4j.so`, `libspeex4j.so` (mod rozpakował je
  do `/tmp`); natywne biblioteki LWJGL (`liblwjgl.so`, `libglfw.so`, `libopenal.so`, …)
  były serwowane z `natives/` przez FUSE; rozgrywka i zapis OK (358 / 494 / 5).
- *Rozmieszczenie w magazynach:* `store_layout.py` — 12 magazynów/instancję, unikalne
  identyfikatory, mody (170–171 plików, 520 MB), resource packi (92), shadery (1277 po
  patchowaniu), konfiguracje, metadane, światy (HENC, 33 MB), logi, backupy.

**Błędy znalezione i naprawione w A17 (wszystkie z testami regresyjnymi):**
1. **FUSE/HENC `O_TRUNC` na otwartym uchwycie** – jądro wysyła `OPEN` przed
   `SETATTR(size=0)`; otwarty uchwyt HENC miał nieaktualną długość, więc zapis krótszy lub
   równy długości nie aktualizował nagłówka na dysku (już 0) i plik zostawał pusty —
   objaw: 0-bajtowe `stats/*.json` i `advancements/*.json` w światach Minecrafta.
   Naprawa: `EncryptedFile::reload_header()` + odświeżanie uchwytów w `setattr`/`open`
   FUSE. Testy: `vfs::fuse_encrypted_open_truncate_rewrite_preserves_new_content` (bez
   poprawki FAIL, z poprawką PASS), `crypto_hlog::henc_reload_header_tracks_external_truncate`.
2. **Łagodny `fabric.mod.json`** – prawdziwe mody mają BOM UTF-8 (`macos-input-fixes`) i
   surowe znaki kontrolne w stringach (`picturemode` i 2 inne); parser usuwa BOM i
   zamienia surowe znaki kontrolne w stringach na escape’y. Test:
   `mods_compat::fabric_mod_json_with_utf8_bom_is_accepted`.
3. **Predykaty wersji Fabric** – `^` jako `SAME_TO_NEXT_MAJOR` (`^0.18.1` akceptuje
   `0.19.5`), `~` jako `SAME_TO_NEXT_MINOR`, metadane builda (`+…`) ignorowane w
   porównaniach; testy w `fabric_version_predicates_and_ordering`.
4. **Zależności jar-in-jar** – identyfikatory i wersje modułów z `META-INF/jars/*.jar`
   (do 2 poziomów, limit 512 JAR-ów / 64 MiB) są raportowane jako `provides` z wersją;
   `mixinextras` uznawany za dostarczany przez Fabric Loader >= 0.15. Testy:
   `jar_in_jar_nested_mod_ids_are_provided_by_outer_mod`,
   `fabric_builtin_mixinextras_satisfies_dependency`.
5. **Nazwy plików resource/shader packów** – sanityzacja usuwała `§`, apostrofy i `!`
   (21 packów w `vanilla-finest` przemianowanych, co psuje referencje w konfiguracji);
   teraz zachowywane są oryginalne nazwy (usuwane tylko separatory ścieżek, znaki
   kontrolne i wiodąca kropka). Test:
   `modpack_roundtrip::modpack_preserves_resource_and_shader_pack_file_names`.
6. **Fixture QA `real_env_seed`** – UUID offline zamiast UUID Notcha (patrz wyżej;
   poprawka środowiska testowego, nie produktu).
7. **QA `verify_files.py`** – pomija pliki z `env.client=unsupported` (2 mody serwerowe
   w `adrenaline`).

**Zmienione pliki (A17):** `crates/crypto/src/file.rs`,
`crates/filesystem/src/fuse_fs.rs`, `crates/mods/src/{fabric_json.rs,manager.rs,version.rs}`,
`crates/content/src/lib.rs`, `crates/modpack/src/lib.rs`,
`crates/minecraft/src/launch.rs`, `crates/instances/src/install.rs`,
`crates/supervisor/src/daemon.rs`, `crates/cli/src/{main.rs,cmd_launch.rs}`,
`tests/common/mock.rs`, `tests/integration/{mock_install.rs,modpack_roundtrip.rs,real_env_seed.rs}`,
`tests/storage/vfs.rs`, `tests/security/crypto_hlog.rs`,
`tests/compatibility/mods_compat.rs`, `docs/{COMPATIBILITY.md,TESTING.md,SECURITY.md}`,
`KNOWN_ISSUES.md`, `PROGRESS.md`.

**Ograniczenia:** rozgrywka na llvmpipe/Xephyr (nie na fizycznym GPU; A15 zweryfikował
start na GPU/Wayland), brak urządzenia audio, brak realnego loginu Microsoft (401
profilu/Realms w logach), wersje 26.x (Java 25) nieuruchamiane; mody z auto-updaterem
zmieniają własny JAR w `mods/` (HORIZON zapisuje plik w magazynie, ale rejestr modów zna
starą nazwę do reimportu). Szczegóły w `KNOWN_ISSUES.md` pkt 6, 8, 21–23.

**Status A17:** zakończony.

---

## Pełny zestaw testów po A16/A17 (2026-12-31)

`./scripts/run-tests.sh` → **43 passed, 0 failed, 2 ignored** (ignorowane:
`real_auth_probe` — uruchomiony osobno z `--ignored`: 1 passed; `real_env_seed` — helper
QA). Nowe testy (7): `auth_flow::client_id_validation_and_endpoint_defaults`,
`vfs::fuse_encrypted_open_truncate_rewrite_preserves_new_content`,
`crypto_hlog::henc_reload_header_tracks_external_truncate`,
`mods_compat::{jar_in_jar_nested_mod_ids_are_provided_by_outer_mod,
fabric_builtin_mixinextras_satisfies_dependency, fabric_mod_json_with_utf8_bom_is_accepted}`,
`modpack_roundtrip::modpack_preserves_resource_and_shader_pack_file_names`
(+ rozszerzone istniejące testy: predykaty wersji, `auth_flow`, `cli_e2e`, `mock_install`).
Release i pakiety (`dist/`) przebudowane po zmianach A16/A17.


---

## A17.1 – Ukrycie scalonego widoku VFS przed systemem (prywatna przestrzeń montowania)

**Powód:** po uruchomieniu gry użytkownik widział w systemie katalog montowania FUSE
(`run/vfs/mnt/<instancja>-<sesja>`) ze wszystkimi folderami (`mods`, `config`, `saves`,
`libraries`, …) obok siebie, choć fizyczne magazyny są rozproszone. Wymaganie: podczas
działającej gry w systemie nie może istnieć jeden katalog z całą instancją, a lista modów
nie ma być widoczna w tym scalonym widoku.

**Zmiana:** supervisor w trybie FUSE wchodzi przed montowaniem w prywatną, nieuprzywilejowaną
przestrzeń nazw użytkownika i montowania (`unshare(CLONE_NEWUSER|CLONE_NEWNS)`, mapowanie
uid/gid bieżącego użytkownika, `mount(MS_REC|MS_PRIVATE)` na `/`). FUSE i gra działają w tej
przestrzeni; w przestrzeni hosta nie ma montowania, a katalog `game_dir` pozostaje pusty
przez cały czas działania gry. Fizyczne magazyny pozostają zwykłymi plikami w osobnych
korzeniach (`storage.roots.*` / XDG) — nadal rozproszone. Awaryjnie, gdy `unshare` jest
niedostępny, supervisor loguje ostrzeżenie i montuje w przestrzeni hosta
(`HORIZON_SHARED_MOUNT_NS=1` wymusza stary tryb do debugowania); tryb `--compat` bez zmian
(staging w katalogu runtime).

**Zmienione pliki:** `crates/supervisor/src/daemon.rs` (`enter_private_mount_namespace`,
log „private mount namespace: active/unavailable”), `tests/integration/cli_e2e.rs`
(asercje: brak montowania w `/proc/self/mounts` hosta, pusty katalog `game_dir` w hoście,
log prywatnej przestrzeni, odczyt plików przez grę w jej widoku VFS), `tests/common/mock.rs`
(echo READBACK z plików zapisanych przez grę), `docs/{ARCHITECTURE,SECURITY,COMMANDS,TESTING}.md`,
`KNOWN_ISSUES.md` (pkt 25), `evidence/` (przeniesione z `docs/evidence-a17`, aby nie trafiało
do pakietów RPM/DEB/AppImage).

**Weryfikacja:** pełny zestaw `./scripts/run-tests.sh` → **43 passed, 0 failed, 2 ignored**;
rzeczywisty klient (Minecraft 1.21.11 + Fabric + modpack `fps`, Xephyr 854x480): sesja
wystartowała, `grep game_dir /proc/self/mounts` = 0 wpisów, katalog hosta pusty podczas gry,
gra weszła do świata i odczytała/zapisała pliki przez prywatny VFS, zamknięcie okna
zapisało świat (`Stopping singleplayer server as player logged out`, `All chunks are saved`,
exit 0), `storage verify` OK. Release i pakiety w `dist/` przebudowane (RPM 7,6 MB,
DEB 10,3 MB, AppImage 10,5 MB).


---

## A17.2 – Shim `xdg-open` dla gry (okna „Open Resource Pack Folder” itp.)

**Powód:** po A17.1 zwykły menedżer plików w systemie nie widział scalonego katalogu, ale
przycisk w Minecraftcie „Open Resource Pack Folder” uruchomił Dolphina przez `xdg-open`
**wewnątrz prywatnej przestrzeni nazw gry** (proces potomny dziedziczy przestrzeń nazw i
środowisko), więc okno pokazywało scalony widok `run/vfs/mnt/<instancja>-<sesja>` z
wszystkimi folderami i modami. Potwierdzone w `/proc/<pid>/ns/mnt` Dolphina (ta sama
przestrzeń nazw co supervisor/gra, `HORIZON_HOME` w środowisku, argument
`.../fps-0893d88d/resourcepacks/`).

**Zmiana:** supervisor w trybie FUSE umieszcza na początku `PATH` gry skrypt
`<runtime>/vfs/open-shim/xdg-open` i eksportuje `HORIZON_GAME_DIR`,
`HORIZON_REAL_XDG_OPEN` oraz `HORIZON_STORE_<KIND>` dla 12 magazynów. Shim:
- argumenty będące ścieżkami pod scalonym katalogiem gry mapuje na fizyczne magazyny
  (`mods/` → magazyn mods, `config/` → config, `resourcepacks/` → resourcepacks,
  `shaderpacks/` → shaders, `saves/` → worlds, `logs/` → logs, pozostałe → metadata/root),
- prawdziwy opener uruchamia przez `systemd-run --user` (usługa w menedżerze systemd
  użytkownika = przestrzeń nazw hosta; fallback: bezpośrednie `exec` z fizyczną ścieżką),
- URL-e i inne argumenty przekazuje bez zmian.

**Zmienione pliki:** `crates/supervisor/src/daemon.rs` (`XDG_OPEN_SHIM`,
`install_xdg_open_shim`, `resolve_real_xdg_open`, env + PATH dla procesu gry),
`tests/common/mock.rs` (mock wywołuje `xdg-open` gdy `MOCK_XDG_CALL=1`),
`tests/integration/cli_e2e.rs` (fałszywy „prawdziwy” `xdg-open` zapisuje argumenty;
asercje: ścieżki przetłumaczone na magazyny mods/config/worlds, URL bez zmian, brak
ścieżki `/vfs/mnt/`), `docs/{ARCHITECTURE,SECURITY,TESTING}.md`, `KNOWN_ISSUES.md` pkt 25.

**Weryfikacja:** pełny zestaw `./scripts/run-tests.sh` → **43 passed, 0 failed, 2 ignored**;
release i pakiety w `dist/` przebudowane (RPM 7,6 MB, DEB 10,4 MB, AppImage 10,4 MB).


---

## A16.1 – Pierwsza próba prawdziwego loginu (diagnostyka i komunikat Mojang allow-list)

**Przebieg (operator zarejestrował własną aplikację „HORIZON CLI” w Entra ID: konta osobiste,
platforma „Klient publiczny/natywny (mobile i klasyczne)”, Redirect URI
`http://localhost/callback`, „Zezwalaj na publiczne przepływy klienta” = Tak, bez sekretu;
Client ID `<operator-client-id>`):**
1. Pierwsza aplikacja (platforma Web, bez public client flows) → `AADSTS70002: must include a
   client_secret` na endpointcie tokenu. Poprawka po stronie rejestracji opisana w
   `docs/AUTH.md` (pkt 4–5, katalog błędów).
2. Po poprawnej rejestracji: Microsoft OAuth (authorize + token + PKCE), Xbox Live i XSTS
   **przeszły**, a `authentication/login_with_xbox` zwróciło HTTP 403
   `Invalid app registration, see https://aka.ms/AppRegInfo`.
3. Artykuł `aka.ms/AppRegInfo` („Java Edition Game Service API Review or Application
   Process”) wyjaśnia: Mojang ręcznie dodaje nowe aplikacje trzecie do listy dozwolonych
   dla API usług gry Java Edition; istniejące launchery/strony zachowują dostęp, nowe
   aplikacje muszą przejść proces zgłoszenia (`https://aka.ms/mce-reviewappid`). Do czasu
   zatwierdzenia Minecraft Services odrzuca logowanie.

**Zmiany:** `crates/auth/src/lib.rs` – `api_error_snippet` (treść błędu API bez tokenów) i
szczegółowy komunikat dla `Invalid app registration` z odnośnikiem do formularza Mojang
(zamiast mylącej podpowiedzi o braku własności); `tests/integration/auth_flow.rs` – mock
zwraca 403 `Invalid app registration` i test regresyjny komunikatu
(`login_reports_missing_minecraft_ownership_and_xsts_family_error`); `docs/AUTH.md` –
sekcja o allow-liście Mojang + wiersze katalogu błędów (`AADSTS70002`, `Invalid app
registration`, 403 bez „Invalid app registration”); `KNOWN_ISSUES.md` pkt 5 –
zaktualizowany o zewnętrzny bloker Mojang; release i pakiety w `dist/` przebudowane.

**Wniosek:** logowanie Microsoft w HORIZON działa do etapu Minecraft Services; pełny login
prawdziwym kontem wymaga zatwierdzenia Client ID przez Mojang (proces zewnętrzny). Do gry
offline w singleplayerze nadal służy sesja QA (`HorizonDev`); do gry online z prawdziwym
kontem bez zgody Mojang pozostaje inny, już dopuszczony launcher.
