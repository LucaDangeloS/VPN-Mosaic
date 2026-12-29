# AGENTS.md — VPNMosaic

Guidance for AI coding agents working in this folder. Read this file and `docs/guide.md` before you change anything.

**Keep this file current.** A change that adds, removes or renames a source file, or alters behaviour described here, updates this file in the same commit. Replace outdated text instead of appending notes per version. `tools/check-project.mjs` (part of `.\dev.ps1 -Test`) fails when a source file isn't mentioned here, a mentioned one is gone, versions differ, a doc link breaks, a UI string lacks Spanish, or a WSL helper has CRLF. It can't check meaning: reread the sections you touched.

The app was called VPNRelay until 0.7. Some identifiers keep the old name on purpose, because installed copies depend on them: the app id `local.vpnrelay.desktop[.dev]` (data folder), `vpnrelay-*` namespaces and runtime folder, `VPNRELAY_*` variables. NRPT rules, adapters, the service and new credentials use `VPNMosaic`; cleanup also recognizes the old names.

## What this project is

VPNMosaic runs several Fortinet SSL VPNs and OpenVPN tunnels at once on a Windows machine. Each VPN runs inside WSL 2 or on its own Windows adapter, so it can't take over Windows networking. With WSL, Windows reaches each VPN's networks through routes that point at WSL.

There are two generations in this folder:

| Generation | Files | Status |
|---|---|---|
| Legacy scripts | `dual_vpn.ps1`, `dual_vpn_dns.ps1`, `forti_tunnel.sh`, `forti_tunnel_dns.sh` | Still used. One OpenFortiVPN tunnel in the WSL root namespace (`vpnrelay0`), with locally configured routes and DNS. Keep these working. |
| Desktop app | `src-tauri/`, `tools/`, `dev.ps1` | Active development. One Rust program (native zgui interface and controller; no webview since 0.9) with PowerShell and bash helpers. Any number of managed VPNs (slots `vpn1` to `vpn250`), each in its own Linux network namespace (WSL 2 backend) or on its own Wintun adapter (Native Windows backend). |

The managed app refuses to start while the standalone `vpnrelay0` link or a pre-0.3 relay link exists. Don't run both against the same gateway.

## Architecture (desktop app)

```
Interface (src-tauri/src/desktop/ui/: mod.rs opens the windows, state.rs holds what they show; see "Interface")
  └─ calls the controller directly (src-tauri/src/desktop.rs): refresh, connect, disconnect, save_connection, save_dns,
     edit_range, answer_prompt, session_log, learned, accept_suffixes, clean_leftovers, save_groups, ...
     (main.rs and lib.rs only start it; build.rs embeds the icon, version and manifest)
       ├─ planner.rs        CIDR collision planning + stable alias leases (pure logic, unit-tested)
       ├─ winroutes.rs      Windows route table + registry reads (IP Helper, no PowerShell)
       ├─ winnative.rs      Credential Manager, HKCU Run key, Windows light/dark mode, TCP connection table, single-instance mutex
       ├─ openvpn.rs        .ovpn allowlist parser, sign-in helpers shared by both backends
       ├─ native/           Native Windows backend and helper service (see "Native backend and helper service")
       ├─ helpers/inventory.ps1   reads the Windows IPv4 route table (JSON)
       ├─ helpers/certificate.ps1 fetches the gateway leaf certificate fingerprint
       └─ on connect, writes a session folder and asks the helper service, or runs helpers/launch.ps1 (UAC prompt)
            └─ elevated helpers/session.ps1 (RunAs, hidden; Windows PowerShell 5.1) → writes windows-started
                 ├─ the app's watcher then runs wsl.exe --user root --exec bash session.sh <vpnN>
                 │     hidden (CREATE_NO_WINDOW), stdio piped to the app; session.ps1 monitors it via wsl-pid.txt
                 │     netns vpnrelay-<slot>, veth pair, OpenFortiVPN, NETMAP, helpers/dns.py
                 ├─ New-NetRoute for each planned destination → WSL next hop
                 ├─ NRPT rule (Add-DnsClientNrptRule) for split DNS suffixes
                 └─ SAML only: the app's loopback listener (gateway::Callback) → helpers/saml-callback.py in the netns
```

Key facts:

- **Numbered slots (multi-VPN, 0.3).** `planner::Profile` is a slot number, serialized as `vpnN` (1 to `Profile::MAX` = 250). A new connection takes the lowest slot with no saved connection and no running session (`save_connection`); removing one frees it (`delete_connection` also drops its DNS-order entry and its learned files, status and log, so the next owner starts clean). The slot fixes everything a session owns, derived the same way in three places that must stay in step:
  - `session.sh` (and `cleanup.sh`): namespace `vpnrelay-vpnN`, relay veth `vrN-host`, transit `/30` at offset `4·(N−1)` from `169.254.231.0` (WSL side `.1`, namespace side `.2`), policy table and rule priorities `21000 + 10·N` and `+1`.
  - `Profile::from_link` (WSL route ownership in the desktop inventory) and `chain.py`/`session.ps1` validation (`^vpn[1-9][0-9]{0,2}$`, ≤ 250).
  - Everything else iterates what exists: saved connections plus session folders (`session_folders_in`, `known_profiles`, `active_profiles`). The watcher lists `sessions/` once per pass. Nothing loops over all 250 slots except allocation.
  Fresh installs start with no connections. For settings from 0.2, see the upgrade instructions in `docs/guide.md`. The connection swatch and its network ranges share a colour by slot (`tone` in `widgets.rs`: eight tones, `--tone-0..7`, repeating).
- **Embedded helpers.** `desktop.rs` uses `include_str!` to embed every file in `src-tauri/helpers/`. On connect, it writes them to `<app_local_data>/sessions/<slot>/` together with `request.json` and `routes.tsv`. A changed helper takes effect only after a rebuild and a **reconnect**.
- **Languages (en, es).** UI text is English in the source, looked up through `t()`, `tf()` (placeholders) and `count()` in `i18n.rs`; the Spanish is in `spanish.rs`. `tr()` translates backend status and error messages sentence by sentence, so keep helper messages short and in whole sentences. Every new string needs a Spanish entry. Language = `preferences.language`, else the installer's choice (`HKCU\Software\VPNMosaic\Language`, written by `src-tauri/windows/hooks.nsh`; the NSIS installer shows a language selector. Its "Components" page is described under "Installer"), else the system. Saving another language calls `Shell::apply_language`, which rebuilds every window (`store.epoch`).
- **Preferences.** The rail's **Settings** opens a separate window owned by the main one (`Shell::open_settings`, `SettingsWindow`); **About** is a dialog. `Settings.preferences` holds `defaultMode` (the watcher calls `set_mode` when a session goes starting → connected), `learning` (off: no absorb, `learned_for` empty) and `theme` (empty follows Windows). `Settings.bookmarks` holds the saved destinations.
- **No terminal windows.** The app is a GUI-subsystem binary in every build. `launch.ps1` and `session.ps1` run hidden, and the app itself spawns WSL with piped stdio. Relay threads append the output to `session.log` (the Log tab) and treat a trailing partial line ending in `:` as a prompt (`prompt_of`: secret when it mentions password/token/code/otp/passphrase/pin). The UI shows it as a form and `answer_prompt` writes the line to stdin. OpenFortiVPN reads passwords with `getchar()`, so pipes work. `session.sh` must never use `read -p` (tty only) or wait for Enter.
- **File-based IPC between processes.** The session folder holds marker files: `status.txt` (`state\ndetail`, read by the UI), `stop`, `linux-stop`, `linux-ready.txt` (WSL next-hop IP), `linux-ending`, `linux-ended`, `dns-ready`, `saml-ready`, `saml-start`, `app-failed` (the app gave up; `session.ps1` ends with its text), `browser-url` (a sign-in page `openvpn.py` asks the app to open), `session.lock`, `detected.json`, `plan-ready`, and `plan-failed` for auto-detection, plus `windows-started`, `wsl-pid.txt`, `session.log`, and the live re-plan files below. `traffic.txt` (0.4) holds `EPOCHREALTIME rx tx` of the relay veth, rewritten once per second by `session.sh`. If you add a marker, also add it to the cleanup list in `Controller::connect`.
- **Routing.** Each namespace has a veth to the WSL root (`169.254.231.0/30` for vpn1, `.4/30` for vpn2, and so on). The WSL root forwards traffic from Windows into the namespace. Inside the namespace, MASQUERADE goes out `vr-tunnel` (the PPP interface), and NETMAP maps alias → original. The namespace keeps a `/32` route to the Windows gateway via the veth. Without it, a full-tunnel VPN sends replies to Windows into the VPN. This bug has happened before.
- **CIDR translation policy (user requirement).** Translate only the smallest range that collides. Use a same-size prefix that preserves host bits, keep aliases stable across reconnects (leases in settings), and show the original CIDR, alias, and conflict in the UI. Prefer a direct route whenever it's unambiguous.
- **Split DNS.** An NRPT rule sends configured suffixes to a per-profile `/32` resolver address. That address is routed to the namespace, where `dns.py` forwards to that VPN's DNS servers only and rewrites A records into aliases. Windows hosts-file entries take precedence over this, also for clients that ask the relays directly: `session.ps1` `Sync-HostsCopy` copies the hosts file to `sessions/windows-hosts.txt` (at start and every 2 s), and `dns.py` and `chain.py` (`HostsFile`) answer its names from it before any server or mode, untranslated (other record types get an empty answer).
- **Route/DNS auto-detection** (`autoDetect`, default on). OpenFortiVPN runs with `--set-routes=1`, and also with `--set-dns=1 --use-resolvconf=0` when a private `resolv.conf` could be bind-mounted in its mount namespace. Without that bind, it always gets `--set-dns=0`, so it can never touch the WSL resolver.
  - Once the tunnel is up, `session.sh` writes `detected.json`: the non-kernel routes on `vr-tunnel`, the tunnel-routed nameservers, the search domains, and `fullTunnel`.
  - `Controller::watch_detection` (a background thread started in `run()`) answers it. `apply_detection` sanitizes the report, saves it as `Connection.detected`, re-plans with the live inventory, and rewrites `request.json` and `routes.tsv`. It then touches `plan-ready`, or writes `plan-failed` with a reason.
  - Only then does `session.sh` run `load_plan`, and `session.ps1` re-reads `request.json` before it installs Windows routes and NRPT.
  - `Connection::networks()` merges manual and detected CIDRs, keeping the broadest of nested ranges. `effective_dns()` adds the detected suffixes, and manual servers win.
  - Manual-only connections (`autoDetect: false`, or older request files without the key) load the plan before the tunnel starts, as before.
- **Full/learn only for VPNs with an internet route.** A split-only gateway (it pushed ranges and no default) drops internet traffic, so full or learn would cut Windows off. There are three guards:
  - `set_mode` refuses when `detected` has networks but not `fullTunnel`, and the UI disables the buttons.
  - `session.sh` `apply_mode` refuses unless `ip route get 1.1.1.1` in the namespace uses `vr-tunnel`. It then writes `split` to `tunnel-mode.txt` and `refused` to `linux-mode.txt`.
  - `session.ps1` adds the `/1` routes only after `linux-mode.txt` confirms full/learn. On `refused` it reports and resets the file to `split`.
- **Namespace forwarding.** `session.sh` sets `net.ipv4.ip_forward=1` inside the namespace. New namespaces copy it from WSL's initial namespace, which may have it off (0 after a WSL restart). Without this, nothing passes from Windows to the VPN.
- **Address map UI.** The rail has "All ranges" (`Page::Map`) and one entry per address block (`blocks_of`: 10/8, 172.16/12, 192.168/16, 100.64/10, public /8), and **DNS** (`Page::Dns`). The **+ Add** button beside the Connections label is always shown; only when all 250 slots are used does its page ask to remove one first. Each ruler row can be kept, excluded, removed or re-aliased by origin through `edit_range`/`release_alias`, and ranges can be added per connection.
- **Tunnel modes (off, split, full, learn).** Switched at runtime through `tunnel-mode.txt`, written by `Controller::set_mode`, which allows only one full or learn VPN across both apps. Three helpers act on it:
  - `session.ps1` adds or removes `0.0.0.0/1` and `128.0.0.0/1` via WSL plus an NRPT `.` rule to the relay, then confirms in `windows-mode.txt` (`Session.mode`).
  - `session.sh` adds or removes policy routing: `iif <uplink>` → main with `suppress_prefixlength 0`, then table `21000 + 10·N` → the namespace. It runs `learn.py` (an AF_PACKET sniffer on `vr-uplink`, writing `learned-routes.json`) in learn mode, and confirms in `linux-mode.txt`.
  - `dns.py` answers any name in full and learn modes, and writes `learned-dns.json` in learn mode.

  **Off** keeps the tunnel and the gateway `/32` but publishes nothing, in every layer: `session.sh` `set_traffic` withdraws the WSL routes and `relay-<slot>` (else another VPN in full mode, or the DNS chain, would still reach it), `session.ps1` removes the planned routes and its split, chain and found DNS rules, the native engine's `wanted_routes` is empty. Windows applies off at once, and leaves it only after `linux-mode.txt` confirms. Plans, aliases and re-plans continue. It is not a valid `defaultMode`.

  `dns.py` also records answers for owned suffixes in every mode. Both helpers record only addresses `ip route get` sends via `vr-tunnel`. Every session adds a `/32` to its gateway via the physical uplink (`gateway-ip.txt`). The DNS relay now runs whenever the VPN has DNS servers, even without suffixes. The planner and the overlap recheck treat `/1` routes as defaults.
- **Learning, merge and split (automatic).** `Connection::absorb` folds `learned-routes.json`/`learned-dns.json` into `Connection.observed` (capped 2048; a DNS answer counts 3 hits). `planner::learned_networks` derives ranges: ≥3 hits → `/24`; ≥3 `/24`s in a `/16` → the `/16`, unless something else lives partly in that `/16` (exclusions, other connections' ranges, foreign Windows routes, own partial ranges). A foreign route appearing inside a merged `/16` splits it back. A foreign route that contains the whole `/16` doesn't block it: the planner aliases. `Settings::wanted` = manual + detected + learned, collapsed, minus `excluded`.
- **Manual priority.** `ConnectionForm.networks` (always route) and `excluded` (never route) are the user's records. Learning never edits them. `edit_range` (pin/exclude/unpin/unexclude) changes them, live too. `save_connection` also accepts a connected profile when only `networks`, `excluded`, `keepAlive`, `rememberPassword` and `autoReconnect` differ (`only_live_fields_differ`), then re-plans with `adapt(force)`; other fields need a disconnect. Removing one lets learning decide again. `Origin` (manual/detected/learned) is shown per mapping. `forget()` drops learned addresses the tunnel reports unrouted.
- **Live re-plan.** While connected, the watcher checks a fingerprint of the Windows route table every 10 s and learned-file mtimes every 60 s. On change `adapt()` re-plans, rewrites `routes.tsv`/`request.json` and writes `plan-update` (unix ms; `plan-sent.txt`). `session.sh` converges NETMAP and routes, writes `linux-routes.txt` and `unrouted.txt`, acks `linux-plan.txt`. `session.ps1` `Sync-Routes` converges Windows routes from `linux-routes.txt`, records `windows-routes.txt`, acks `windows-plan.txt`. `dns.py` reloads translations when `request.json` changes. `adapt` waits for the previous ack (30 s) unless forced.
- **Hands off when inactive.** With no active session, the app doesn't start WSL: `wsl_running()` (default distro in `wsl --list --running`, cached 5 s) gates WSL inventory and housekeeping. Leftover Windows objects (`VPNMosaic *` NRPT rules in the registry, stale recorded routes) are listed in the UI. **Remove** runs `cleanup.ps1 -Run` elevated. Nothing is cleaned without the user. `Get-ForeignFullTunnel` in `session.ps1` refuses Full/Learn, or reverts to Split within 10 s, when another VPN (FortiClient etc.) holds a default or `/1` route on a tunnel adapter.
- **Housekeeping (crash recovery).** The rule for whether a session is alive: the elevated `session.ps1` holds `session.lock` exclusively. In WSL, `session.sh` holds `/run/vpnrelay-desktop/vpnrelay-<slot>.lock` and has processes in its namespace. Nothing that has an owner is ever touched. The watcher thread does three things:
  - Every 2 s it checks for an abandoned session (status connected or stopping, or starting for more than 10 min, with no lock) and marks it failed.
  - Every 5 min, and when it finds an abandoned session, it runs `cleanup.sh` as WSL root. That removes the orphan namespace, link, routes, policy rules or table, NAT, temporary files and the forwarding state.
  - It deletes files from older versions (`inventory.ps1`).

  Windows objects need elevation, so the next connect handles them:
  - `connect()` moves the previous session's records (`request.json`, `linux-ready.txt`, `gateway-route.txt`, `windows-mode.txt`) to `previous/`.
  - `session.ps1` then runs `Clear-StaleWindowsObjects` (in `cleanup.ps1`, dot-sourced). It removes `VPNMosaic <slot>` NRPT rules without a live owner, plus stale sessions' routes, matched by WSL next hop and prefixes that no live session of either app claims. The gateway `/32` is removed only when it matches the recorded next hop and interface.
- **Speed.** The Windows route inventory uses `winroutes.rs` (`GetIpForwardTable2`, milliseconds) instead of PowerShell `Get-NetRoute` (about 3 s cold). Keep it that way. `inventory.ps1` remains only as the reference for the ignored equivalence test. Connect runs the certificate probe in parallel with the inventory. The helpers poll every 150–250 ms, and the UI polls every 400 ms while a session is changing state.
- **Certificate trust.** OpenFortiVPN always runs with `--trusted-cert=<approved sha256>` and an **empty CA store** (`SSL_CERT_FILE=/dev/null`), so only the user-approved leaf is accepted. When the leaf changes, the UI shows a review prompt, like FortiClient. Some gateways rotate certificates often. Never weaken this check or auto-accept a certificate.
- **Authentication modes.**
  - `password`: `--username` (asked in the app if blank) and `--no-ftm-push`, so OpenFortiVPN asks for a typed OTP instead of a FortiToken push. Without that flag, the 2FA prompt never appears.
  - `saml` (IdP/browser login): `start_tunnel` binds `127.0.0.1:<samlPort>` (default 8020) before WSL starts. `Controller::browser_sign_in` waits for `saml-ready`, opens `gateway::saml_url` in the default browser, takes one valid callback (`gateway::Callback`, ≤ 5 min), touches `saml-start` (then `session.sh` starts `openfortivpn --saml-login=<port>` in the netns) and passes the ID on stdin to `saml-callback.py` there. The ID is never written to a file. No elevated process listens or opens a browser.
- **Elevated scripts and the session folder.** The folder belongs to the user, so `session.ps1` and `cleanup.ps1` open it only through `Test-File`, `Read-Text`, `Write-Text` and `Remove-File`, which impersonate the user (`-UserToken`, a handle inherited from the service). A swapped junction then gives nothing the user didn't have. Never use a plain cmdlet on a session path there, and never run `wsl.exe` from an elevated script.
- **OpenVPN.** `openvpn.rs` parses the profile against an allowlist and rebuilds the configuration, without its servers (`Client.remotes`). `helpers/openvpn.py` (WSL) and `native/engine/openvpn.rs` (native) run one client process per server, one at a time, and **must follow the same rules**:
  - The client connects to our management interface: a Unix socket in a private folder, or a loopback listener that checks the peer is the child process. `--management-hold`, `--auth-retry interact`.
  - Username, password and key passphrase are kept for the next server; codes are asked again. `SCRV1` answers a static challenge, `CRV1` a dynamic one, `cr-response` a `CR_TEXT`. `OPEN_URL`/`WEB_AUTH` pages must pass `sign_in_url` and are opened by the unelevated app.
  - Text from the server is shown only as `One-time code (…):`, so it can never be classified as a password prompt and receive the saved one. Raw client output is never logged.
  - A refused sign-in ends the session; no answer moves on to the next server; a lost tunnel ends the session (reconnection starts a new one).
  - The resolver's last line, `# OpenVPN ready <ip>`, tells `session.sh` which server answered.
- **Reconnection** (`Reconnect` in `desktop.rs`; `ConnectionForm.autoReconnect`, default off). The watcher adds an entry when a session goes connected → failed without a `stop` file, and starts due entries one at a time through the normal `connect` (`preview: None`). Attempts back off by `RECONNECT_DELAYS`; an unreachable gateway only uses up `RECONNECT_CHECKS`. An attempt with a prompt, SAML or UAC is made once. A refused saved password or a certificate review pauses it with a notice. Never accept a certificate or repeat a dialog unattended. The mode is restored on connect. Entries live in memory only.
- **Groups** (`Settings.groups`, `save_groups`, `groups.rs`). The queue is in `state.rs` (`next_member`): it starts the next member when nothing is busy, starting, stopping or under review, and stops on a preflight error.

## Environment

- Windows 11 with WSL 2 in **NAT** networking mode (default distro Ubuntu). Use PowerShell 7 or Git Bash for development. The elevated helpers run under **Windows PowerShell 5.1** (`powershell.exe`), so keep them 5.1-compatible: no `??`, no ternary, no `&&`.
- WSL needs `openfortivpn` (≥1.20 for SAML; 1.23.1 tested), `iproute2`, `iptables` with NETMAP, `python3`, `sudo`, and optionally `dnsutils`.
- Toolchain: stable Rust MSVC (`~/.cargo/bin` may not be on PATH; `dev.ps1` adds it) and VS C++ Build Tools. Node.js/npm only for the project checks and to package the installer.
- Shell commands in this environment are proxied through `rtk` (see the user's global CLAUDE.md). Under it, `rg` may be missing and `grep` output is filtered. Use `rtk proxy <cmd>` or the Read tool for exact output.

## Commands

| Task | Command |
|---|---|
| Run the dev app (separate settings, no install) | `.\dev.ps1` (→ `cargo run`; without the `installed` feature the app is "VPNMosaic Dev", id `local.vpnrelay.desktop.dev`) |
| Full test suite | `.\dev.ps1 -Test` |
| Workspace cleanup (keep newest installer; drop incremental cache and `__pycache__`) | `.\dev.ps1 -Clean` (add `-Deep` for `cargo clean`, ~7 GB, full rebuild after) |
| Remove leftovers of crashed sessions in WSL (spares live ones) | `wsl.exe --user root --exec bash src-tauri/helpers/cleanup.sh` |
| Rust unit tests (planner, controller and interface logic; `--no-default-features` would skip all but the planner's) | `cargo test --locked --manifest-path src-tauri/Cargo.toml --lib` |
| Plan a detection report against live route tables (read-only, Windows) | `cargo test --manifest-path src-tauri/Cargo.toml --lib -- --ignored` |
| DNS relay unit tests (`test_dns.py`, `test_chain.py`) | `wsl.exe --exec python3 -B -m unittest discover -s src-tauri/tests -v` |
| Project consistency (versions, this file, links, Spanish, LF) | `node tools/check-project.mjs` |
| Managed-tunnel integration (mocked VPNs, disposable namespaces, includes SAML) | `wsl.exe --user root --exec unshare --mount --net --propagation private bash tools/test-managed-wsl.sh` |
| OpenVPN sign-in and failover with real peers (11 scenarios in parallel; needs `openvpn` and `python3-cryptography`) | `wsl.exe --user root --exec python3 -B tools/test-openvpn.py` |
| Certificate pinning of OpenFortiVPN | `tools/test-gateway-pin.py` |
| Live DNS diagnostic | `.\tools\Test-VpnRelayDns.ps1 -Name host.example [-Dev] [-Profile vpn2]` |
| Test installer | `.\dev.ps1 -Installer`: `cargo build --features installed`, then `tauri bundle` only packages it (`tauri.conf.json`; the program has no Tauri code, so its "bundle type" warning is expected). Makes `src-tauri/target/debug/bundle/nsis/VPNMosaic_<ver>_x64-setup.exe` and copies it to the top of `dist/`. |

Before you report work as done, run `.\dev.ps1 -Test`. It also parse-checks the `.ps1` helpers. A stray `}` in `launch.ps1` was shipped once. For bash, run `wsl.exe --exec bash -n <file>`. Keep `.sh` and `.py` helpers **LF**-terminated.

## Versioning

When you ship a new installer, bump the version in **all** of these: `package.json`, `package-lock.json` (top two entries), `src-tauri/Cargo.toml`, the `vpnmosaic` entry in `src-tauri/Cargo.lock`, and `src-tauri/tauri.conf.json`. The last one sets the installer file name. Current version: **0.9.1**.

**After every successful installer build, copy the newly built installer to the top level of `dist/` and overwrite the existing installer for that version.** Verify that the copy in `dist/` matches the new build.

## Safety rules for agents

- **Don't disturb live sessions.** Test in disposable namespaces (`unshare --net`) and in the dev app. Never change the real Windows route table, NRPT rules, or WSL root routes without asking first.
- **Credentials and MFA are the user's.** Live logins need the user's password, OTP, or browser IdP sign-in. Ask the user to do them, and never store secrets in files.
- Before you claim a fix works, reproduce the failure. Say plainly when something was verified only with mocks and not against a real gateway.
- Never disable certificate pinning or the empty-CA-store behaviour. Never pre-populate default connections in fresh installs.
- The helpers run elevated or as root. Validate every value read from `request.json` (hostnames, ports, CIDRs, and SAML IDs `[A-Za-z0-9-]{1,950}`), and pass arguments as arrays, never through string-built shell commands.
- **The helper service runs as LocalSystem without a prompt.** It must only start files from its own Program Files folder (`installed_safely`), only for callers whose image is the same `vpnmosaic.exe`, and only for the caller's own session folder without reparse points (`plain_directories`). Never make it run anything from a user-writable path, accept arbitrary command lines, or read secrets. Elevated processes connect to user pipes with `SECURITY_IDENTIFICATION` only, and the native engine writes no files: it reports over its pipe and the unelevated app writes the session files.

## Adding a VPN type

`ConnectionForm.kind` (`VpnKind` in `desktop.rs`, lowercase, default `fortinet`) selects it; changing it needs a disconnect. A new type needs: the enum value and an entry in `KINDS` (`widgets.rs`), its form fields and validation, a branch in `session.sh` that brings up `vr-tunnel` and leaves the rest of the pipeline alone (netns, veth, NETMAP, DNS, detection), prompts over the same stdin pipe, optional packages in `hooks.nsh`, and server verification at least as strict as the current ones.

## Roadmap and open items

Not verified against real systems yet (mocks, unit tests or WSL peers only):
- Helper service: elevated scripts started with `-UserToken` and a clean environment, in an all-users installation.
- Native Windows: Wintun and DCO adapters, routes, NRPT, teardown, and OpenVPN sign-in over the loopback management listener.
- Real gateways: SAML through the app's own listener, pushed routes and DNS, reconnection after a drop, OpenVPN Access Server or cloud SSO pages.
- Windows side of full and learn modes, live re-plan and leftover removal: the WSL sandbox can't run them.

Not done: overlap translation, DNS chain and Learn mode on native Windows; DTLS; IPv6; UDP in recent destinations; Linux and macOS adapters.

## Passwords, tray, traffic and destinations (reasoning in `docs/investigation.md`)

- **Saved passwords.** `ConnectionForm.rememberPassword` (default off; live-editable). `Connection.key` is a stable per-connection identity (generated in `run()` for older settings and in `save_connection` for new ones), so a reused slot never inherits a credential. `Account` = installation folder name + key + host + port + username; Credential Manager target `VPNMosaic/<installation>/<key>/<host>:<port>`, username stored as the credential's user and compared on read. `prompt_of` returns `PromptKind` (username/password/code/other); only `password` (account password; not new/confirm/old/expired) is autofilled, once per attempt (`Console.autofilled`). A typed password is held in `Console.candidate` and written by `commit_password` only on starting → connected. A failed autofilled attempt puts the slot in `autofill.1` so the next attempt asks. Notices (`Controller.notices`, `Session.notice`) report store failures separately. Credentials are deleted on: option off, SAML, host/port/username change, delete, **Forget saved password**. Never log or persist the secret elsewhere.
- **Tray and startup.** `tray.rs` (`tray-icon` crate). Left click → `Shell::toggle_dashboard` (borderless, always on top, no taskbar button, hides when it loses focus; the 300 ms guard stops the click that hid it from reopening it); right click → menu rebuilt by `tray::update` from `Controller::tray_view` when it changes (checked once a second by the watcher, which calls `Controller.listener` with a `Notice`). Connecting from the tray opens the main window and runs the normal connect (plan + certificate review). Quit with active sessions asks first; `finish_sessions` stops them (≤ 20 s) before the app exits. Preferences `startWithWindows` (HKCU Run value = product name, `"<exe>" --autostart`), `startMinimized` (both windows are created hidden; `start` shows the main one unless autostarted and minimized). One instance per installation: `winnative::first_instance`; a second launch writes `show-request` in the app data folder and exits, the watcher shows the main window.
- **Traffic.** `session.sh` writes `traffic.txt` once per second with builtins only. The watcher feeds `Traffic::tick` every second for connected slots: rate = byte delta / WSL timestamp delta; counter decrease → new baseline (totals kept); no fresh sample for 4 s → gap (`None`) and `healthy: false`. 300 samples, drawn by `traffic.rs`.
- **Recent destinations, inspector, Route via.** `observe_destinations` (every 2 s while connected, `preferences.recentDestinations`, default on) reads `winnative::tcp_flows` (established IPv4 TCP + PID → `process_name`), resolves each address with `Paths::path_of` (longest planned mapping of connected sessions, confirmed by the Windows route table's next hop being a session's WSL hop; the full/learn VPN otherwise) and names from `learned-dns.json`. In memory, 5 minutes, ≤ 300 rows. `inspect` resolves a name with the Windows resolver, reports via/original/rule/Windows route/DNS owner/equivalents (same host across overlapping VPNs, host bits preserved by `translate`)/candidates/pending ack. `route_via` keeps session-only rules in `Controller.session_rules`; `settings()` injects them into `Connection.session_networks/session_excluded` (`#[serde(skip)]`, never saved), `manual()`/`exclusions()` include them, `Origin::Session`. Rules are dropped when the session leaves connected; `save` converts them with `edit_range`.

## Interface (`src-tauri/src/desktop/ui/`)

Drawn by [zgui](https://github.com/zortax/zgui): components and signals like Leptos, CSS for style, the GPU for drawing. It is young, so the version is pinned to a commit in `Cargo.toml`; crates.io lacks calls used here. When you update it, look at every page in both themes.

- `mod.rs`: `run`, `Shell` (opens, shows and hides the main, dashboard and Settings windows), the rail, and the Win32 calls zgui has no equivalent for. `state.rs`: `Store` (snapshot, sessions, traffic, page) refreshed by its poller, `Task` (busy and error), the connection flow and the group queue. A controller call goes through `store.run` (another thread) inside `store.perform` or `store.change`; only the UI thread touches signals, others use `post` in `mod.rs`.
- Pages: `overview.rs`, `groups.rs`, `destinations.rs` (inspector, bookmarks, recent), `address_map.rs`, `events.rs`, `profile.rs` (a connection's tabs), `connection_form.rs`, `dialogs.rs` (confirmations, About, Settings, DNS), `tray.rs`. Shared: `widgets.rs`, `traffic.rs` (charts), `icons.rs` (Lucide outlines), `cidr.rs`, `i18n.rs`, `spanish.rs`.
- `style.css` is the whole style; `light.css` and `dark.css` only hold colours, and `Root` installs the one in use.
- **Graphics.** `run` asks for Vulkan first (`ZGUI_BACKENDS`), with DirectX 12 and OpenGL as fallbacks: DirectX 12 compiles its shaders for 4 to 6 s on every start, Vulkan starts in about 0.5 s.
- **Traps in the pinned version.**
  - In `view!`, a component or element without children that is followed by `{…}` takes it as its children: give it an empty `{}`.
  - Nothing posted with `Ui::post` runs while every window is hidden or minimized (it waits for a repaint Windows never sends), so the tray would stop answering. `post` also wakes the window (`native::wake`), and `Store::poll` does it while `Store::run` waits for an answer.
  - An endless CSS animation keeps most of a core busy: use none.
  - Windows are created with the light or dark mode of that moment as a fixed choice, so `prefers_dark` never changes afterwards. `Store.system_dark` follows the registry instead (`winnative::appearance::watch`, `Shell::follow_system`).
  - Sizes in `rem` change after a window is minimized and restored: use `px`.
  - A canvas inside a closure that runs again panics: wrap it in `Kept` (`traffic.rs`).
  - No `:has()`, SVG paint properties or `prefers-reduced-motion`.
- To try it without a VPN, start the program with `LOCALAPPDATA` set to an empty folder; settings and session folders are read from there.

## Native backend and helper service

- **Close to tray.** Closing the main window always hides it (the `closeToTray` preference is kept for old settings but ignored). Quit is in the tray menu.
- **Backends.** `ConnectionForm.backend` (`Backend::Wsl` default, `Backend::Native`; serialized lowercase; not a live field). `backends` command: `wsl` (installer choice in `HKCU\Software\VPNMosaic\Backends`, default true), `native` (`wintun.dll` next to the executable), `helper` (broker pipe exists), `preferred` for new connections.
- **Native Windows backend** (`src-tauri/src/native/`). `connect` refuses native plans that need an alias (no NAT on this path) and skips the DNS relay address; it writes `request.json`, status `starting` and `native-start`. The watcher then runs `Controller::run_native`: it holds `session.lock`, creates a random private pipe (`vpnrelay-<32 hex>`, first instance only), starts `vpnmosaic.exe --native-session <pipe>` through the helper service or `ShellExecuteEx runas`, checks the connecting process image, sends the start request (profile, gateway, username, auth, SAML port, pin, routes = alias-free originals, dns servers/suffixes) and maps engine events to the usual files: `status.txt`, `session.log`, `detected.json` (→ `apply_detection` → `plan-ready`, forwarded as `{"plan"}`), `linux-ready.txt` = `native` (owned routes then match next hop `0.0.0.0`), `windows-routes.txt`, `gateway-route.txt` (`prefix hop index`), `windows-mode.txt`/`linux-mode.txt`, `windows-plan.txt`/`linux-plan.txt` (acks for `plan-update`), `traffic.txt`. `stop`, `plan-update` and `tunnel-mode.txt` are forwarded. Prompts go through `prompt_of` and the saved-password autofill like WSL prompts; answers are JSON lines (`Console.native`). The app (unelevated) opens a sign-in page only if it equals `gateway::saml_url`, or for OpenVPN passes `sign_in_url`.
  - Files: `mod.rs`, `broker.rs`, `pipe.rs` (private pipes), `engine.rs`, `gateway.rs`, `ppp.rs`, `netcfg.rs`, `wintun.rs`.
  - `engine.rs` (elevated): re-validates everything (`slot_of`, `checked`: aligned CIDRs ≥ /8, DNS servers and suffixes), signs in (`gateway.rs`: rustls with a pinned-leaf verifier that still checks handshake signatures, `/remote/logincheck` with `ret=2`/`tokeninfo` one-time codes, or the SAML callback), reads `/remote/fortisslvpn_xml`, reports `detected`, waits ≤ 60 s for the plan, opens `/remote/sslvpn-tunnel`, negotiates LCP/IPCP (`ppp.rs`, pure logic), creates the Wintun adapter `VPNMosaic vpnN` (stable GUID per slot; removed when its handle closes, also on a crash), sets the address and MTU (`netcfg.rs`), adds on-link routes, `/32` routes for DNS servers outside the planned ranges, a gateway `/32` via the uplink when a route would contain the gateway, and NRPT rules written to the registry (`DisplayName` `VPNMosaic vpnN` / `VPNMosaic vpnN full tunnel`, `Comment` `VPNMosaic native session`; the existing cleanup recognizes them). Full mode adds `0.0.0.0/1` and `128.0.0.0/1` unless another adapter already carries them. Learn mode is refused. PPP echo every 10 s; no reply for 60 s ends the session. Pipe EOF (app gone) ends and cleans up.
  - Tests: `ppp` negotiation, XML/login parsing, SAML callback checks, a fake TLS FortiGate (`tests/fixtures/gateway-*.der`, test-only key) that runs password + code sign-in, settings and a PPP echo end to end, and a pipe round trip. Wintun, routes and NRPT need elevation and are **not** covered by tests.
- **Helper service** (`native/broker.rs`, `vpnmosaic.exe --broker`, service `VPNMosaicBroker`, pipe `VPNMosaic.Broker` with SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)`: clients can talk but not create instances; `pipe::CLIENT_ACCESS`). Installed by the installer for per-machine installs (`--install-broker`, refuses outside Program Files; `--remove-broker` on uninstall). Requests: `native` (starts the engine as LocalSystem), `wsl` (starts the installed `helpers\session.ps1 -Session <folder>` with the caller's linked administrator token via `CreateProcessAsUserW` on `winsta0\default`, because the session talks to the caller's WSL), `cleanup` (installed `cleanup.ps1 -Run -Base -Report`). Standard users get `standard-user` and the app falls back to UAC. `launch.ps1` is then not used. Scripts get a clean environment (`clean_environment`: machine variables plus the caller's profile paths, system `PSModulePath`) and one inherited handle, the caller's unelevated token. Per-user installations have no service: they run the helpers from the user's own folder after a UAC prompt, which is not a security boundary.
- **Installer.** `installMode: "both"` (per-user or per-machine page). Resources: `helpers/session.ps1`, `cleanup.ps1`, `wintun.dll` and its license (`vendor/wintun/`, Wintun 0.14.1 amd64, zip SHA-256 `07c25618…ef51`, signed by WireGuard LLC; redistributed under its prebuilt-binaries license alongside software that uses only its API). The "Components" page replaces "VPN types": WSL 2 backend (+ Fortinet/OpenVPN packages), Native Windows backend (unchecked → `wintun.dll` deleted), Helper service (enabled only for all-users installs). Writes `Backends`.

## Prompts and expired passwords

- `prompt_of` masks passwords only (and classifies the prompt, see 0.4 features). One-time codes (token, code, OTP, two-factor) are shown as typed, by user request.
- OpenFortiVPN (and OpenConnect) cannot renew an expired FortiGate password, and the exchange is not public. `open_portal` opens `https://host:port/remote/login` in the default browser instead. Never reimplement the renewal without a captured real exchange.
- **Keep alive** (`ConnectionForm.keepAlive`, off by default): for gateways that drop idle sessions. `session.sh` sends one ping into the tunnel every 300 s, independent of traffic. The target is the VPN's first DNS server, else the base address of a route on `vr-tunnel`, else 1.1.1.1. `VPNRELAY_KEEPALIVE_SECONDS` overrides the interval for tests only. It can be toggled while connected: `save_connection` writes `keep-alive.txt` (0/1), which `session.sh` follows.

## DNS chain (0.2.0)

Names no VPN domain rule covers, while no VPN is in full or learn mode:
- `session.ps1` `Sync-ChainRule` (runs every 2 s) adds a `.` NRPT rule `VPNMosaic <slot> chain` with NameServers `[WSL address, system DNS...]`.
  - The system DNS servers are those of the default-route interface. They are written to `sessions/system-dns.txt`.
  - Listing them after the chain makes Windows fall back to them if the chain is down. Windows falls back only on a timeout, not on NXDOMAIN.
  - Each live session adds an identical rule, and duplicates are harmless.
  - The rule is removed when any session folder's `windows-mode.txt` is full/learn, before this session's own full rule, and at disconnect. Cleanup treats it like any `VPNMosaic <slot>` rule.
- `chain.py` runs one per WSL instance in the root namespace, on the WSL address port 53.
  - Lifetime: `chain_start` at ready, under `$runtime/chain.lock`; `chain_stop` when the last `*.active` is gone; `cleanup.sh` too.
  - Wave 1 asks the system DNS servers only, in order. A reply other than SERVFAIL/NXDOMAIN/REFUSED is final, so the VPNs never see those names.
  - Wave 2 asks every enabled VPN's relay at the same time. The relays are the connected ones, listed in `$runtime/relay-<slot>` and ordered by `sessions/dns-chain.json`. Each relay is asked on `dns.CHAIN_PORT` (5300), which answers any name, translated.
  - The first relay in the user's order with an answer wins. If no level answers, the wave-1 reply is returned.
- Found names (0.5.x). A slow chain answer (over ~1 s, e.g. a cold VPN DNS) makes Windows ask the system DNS listed after it. Its NXDOMAIN is then cached for every program: Burp/Java reported "Unknown host" while a browser with a cached address still worked. Fix:
  - `chain.py` `remember` writes the name to the winner's `sessions/<slot>/chain-names.txt`. It does so only if wave 1 said NXDOMAIN (not just timed out) and the winning reply has answers. At most 64 names, validated with `dns.HOST_NAME`.
  - `dns.py` treats those names as owned on port 53, so they are learned like suffix names. That feeds **Seen on this VPN**, where the user can save the domain as a suffix permanently.
  - `session.ps1` `Sync-FoundRule` (every 2 s) keeps an exact-name NRPT rule `VPNMosaic <slot> found` pointing at the slot's relay, with no system fallback, then runs `Clear-DnsClientCache`. Names under the slot's suffixes or held by another rule are skipped. The rule is removed at disconnect, and cleanup removes it like any `VPNMosaic <slot>` rule. `chain-names.txt` is cleared at each connect.
  - The native backend has no chain: internal domains outside the gateway's suffixes must be added as domains.
- `Preferences.dnsOrder` holds the order and the toggles. `dns_levels(connections)` lists each saved connection once (removed ones dropped), and new ones come last, enabled. `Controller::save` and `connect` write `dns-chain.json`. The order is set on the main window's **DNS** page, saved on each change by `save_dns_order`. `save_preferences` (Settings window) keeps the stored order.
- Not covered: sessions of the other installation (dev vs installed) don't see each other's full mode, and IPv6 DNS servers are ignored.
