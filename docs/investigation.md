# VPNMosaic investigation and feature proposals

**0.7.1** — VPNRelay is now VPNMosaic. Earlier notes use the name at the time of the investigation. Temporary mappings now have an explicit **Delete mapping** action in the address map, Routes, destination inspector and tray.

**Baseline** · VPNRelay desktop 0.3.2 on Windows 11 with WSL 2 · **Implementation updates** [0.4.0](#status-in-040), [0.5.0](#status-in-050) and [0.6.0](#status-in-060)  
**Scope** · Source review of Fortix, t-forward, pterodapter and Wayfork, plus a desktop interaction prototype using sample data

The strongest reason to choose VPNRelay is simultaneous access to networks that reuse the same private addresses. The next release could make that capability easier to use day to day. Start with optional password storage, a tray dashboard and traffic graphs. Then add recent destinations and a route inspector that explains which address to use when VPNs overlap. Treat native Windows tunneling as a separate engineering project.

The features below are proposals. The interactive concept was exercised at 320 and 736 pixels wide, including routing an IP, inspecting a collision, undoing a rule and switching authentication methods. The review did not test a native backend against a live gateway.

## Status in 0.4.0

| Proposal | 0.4.0 | Notes and refinements |
|---|---|---|
| Optional password storage | Done | Credential name excludes the username, which is stored as the credential's user and checked on every read. This covers blank usernames resolved at the prompt. A stable per-connection `key` replaces the reusable slot in the identity. The prompt parser has an explicit challenge type, and only the account password is autofilled, once per attempt. |
| Tray and startup preferences | Done | Native tray menu and a borderless dashboard window. Start with Windows, Start minimized and Close to tray are independent. A per-installation mutex keeps one running instance, and a second launch shows it. Quitting with live sessions asks, then disconnects. |
| Traffic graphs and uptime | Done | `session.sh` samples the relay veth in the WSL root namespace with shell builtins, so no persistent helper is needed: everything Windows exchanges with a VPN crosses that veth. The rate is computed on the WSL clock, a counter decrease starts a new baseline, and missing samples are gaps. Latency was left out: a split-only VPN has no universal health target. Sample freshness serves as the liveness signal instead. |
| Recent destinations and Route via | Done (TCP) | Windows TCP table every 2 s, in memory for 5 minutes. Names come only from the VPN DNS relays' answers. Route via, Keep direct, Undo and Save permanently are session-only rules that never reach `settings.json`. The inspector waits for the Windows plan acknowledgement. UDP flows are not observed. |
| Network tree, topology and diagnostics | Partly | Inspector ("Where does this destination go?"), equivalents across overlapping VPNs, and a searchable Windows → VPN → range → host tree. Bookmarks, tags, the unified event console and animated topology are not done. |
| Automatic reconnection and groups | Not done | Every connect needs a UAC prompt and usually MFA, so unattended retries would pop dialogs. The 0.5 helper service removes the prompt; MFA remains. |
| OpenVPN, native backend | Native in 0.5 | See below. OpenVPN unchanged. |

### Fewer UAC prompts: run elevated or use a broker?

Every connect starts `session.ps1` through `Start-Process -Verb RunAs`, so Windows asks once per connection. There are three ways to reduce this.

1. **Run the whole app as administrator** (a manifest or "Run as administrator"). `launch.ps1` inherits the token, so `RunAs` stops prompting. That costs one prompt per app start instead of one per connect. The drawbacks:
   - Windows does not start elevated apps from the Run key, so autostart would need a scheduled task with highest privileges.
   - The WebView2 UI and the gateway's password portal window, which shows a remote page, would run elevated.
   - The SAML browser would open elevated unless it is launched through the non-elevated shell (`explorer.exe <url>`). An elevated browser does not share the user's normal profile and sign-in cookies.
   - Drag and drop from Explorer stops working.
2. **An elevated broker installed once** (Fortix's model: an unprivileged app plus a privileged service). This means one prompt at install and none afterwards. The catch: the installer is per-user today, under `%LOCALAPPDATA%`. A broker that silently runs scripts from a user-writable folder would let any process running as the user gain admin rights without a prompt. The broker's helpers must live in an admin-only location (a per-machine install under Program Files). It must accept only validated requests (slot, session folder) and never run code from the session folder.
3. **Keep one prompt per connect** (current).

Recommendation: option 2 for the long term. It also unlocks unattended reconnection. Option 1 is a cheap opt-in only with the SAML de-elevation fix and a scheduled-task autostart.

**Chosen: option 2** (implemented in 0.5.0, see below).

## Status in 0.5.0

| Item | 0.5.0 | Notes |
|---|---|---|
| Close to tray | Done | Closing the window always hides it; Quit is in the tray menu. |
| Helper service (broker) | Done | `VPNRelayBroker`, LocalSystem, installed only with an all-users installation under Program Files. Starts the native engine as LocalSystem, or the installed `session.ps1`/`cleanup.ps1` with the caller's own linked administrator token (the WSL side must run as the user). Callers must be the same `vpnrelay.exe`; session folders must be the caller's own and free of junctions at launch. Standard users fall back to UAC for WSL sessions. Residual risk: a same-user process could swap the session folder after the check, so the elevated WSL helper's marker writes are not fully protected. Moving WSL session state to a broker-owned folder would close this. |
| Native Windows backend | Done (first version) | Own Rust implementation, not copied from the GPL references: pinned-leaf rustls, Fortinet sign-in (password, one-time code, SAML callback), `fortisslvpn_xml`, PPP LCP/IPCP, Wintun 0.14.1, IP Helper routes, NRPT via registry. The engine runs elevated, writes no files and talks only to the app's private pipe. Not supported natively: address aliases for overlapping ranges, learn mode, the DNS relay/chain and answer rewriting, DTLS. Verified only with unit tests and a local fake TLS gateway, **not** against a real FortiGate or with a live Wintun adapter. |
| Installer choices | Done | Per-user or per-machine, then Components: WSL 2 backend (with packages), Native Windows backend (Wintun), Helper service. |
| Automatic reconnection | Not done | Now possible without UAC prompts. Still blocked by MFA for most gateways; consider it for saved-password, no-code connections only. |

## Status in 0.6.0

| Area | Result |
|---|---|
| Overview | Combined or per-VPN traffic, one- and five-minute graphs, keyboard and pointer sample inspection, session totals and gaps for unavailable measurements. |
| Topology | Updated in 0.6.1. Native VPNs branch directly from Windows, and WSL VPNs share a WSL 2 node. Each row opens the session or its routes. Use the destination inspector to check the installed route for a host. |
| Destinations and tray | Filter recent destinations, save local bookmarks with names and tags, and use the shared IP routing controls in the tray. Recent history remains temporary. Bookmarks persist until removed. |
| Diagnostics | Filter the last 300 observed changes by VPN or category, including sign-in requests, route counts, DNS and errors. Pause, resume or clear the feed. A window reload clears it. |
| Presentation | Consistent connection colors, responsive light and dark views, reduced motion and English and Spanish UI. The name remains VPNRelay pending a naming decision. |

## Status in 0.7.0

OpenVPN now has an initial [profile importer and two execution paths](guide.md#add-an-openvpn-connection). WSL uses the distribution's OpenVPN client in a network namespace. Native Windows uses the separately installed OpenVPN Community 2.7 client and a dedicated DCO adapter. The installer selects WSL by default only when it finds a registered WSL 2 distribution.

The isolated WSL tests exercised real UDP and TCP tunnels, route and DNS detection, traffic and cleanup. Live native adapter creation, routing, NRPT and teardown are still pending. Further profile compatibility work includes encrypted keys, multiple remotes and interactive MFA.

## Status in 0.8.0

| Area | Result |
|---|---|
| Reconnection | Done, off by default. Attempts that need the user are made once, then it pauses. A changed certificate always waits for a review. |
| Groups | Done as a queue in the main window. Members keep their own sign-in and review. |
| OpenVPN | Several servers, encrypted keys, static and dynamic challenges, pending text codes and browser sign-in, driven over the management interface. Tested in WSL with real OpenVPN 2.6 peers. The native path shares the rules but was only unit-tested. |
| Helper service | The 0.5 session-folder issue is closed: elevated scripts open that folder only while impersonating the user, and start with a clean environment. Not yet exercised with an installed service. |

### Remaining work

- **Native Windows** — Overlap translation, DNS relay chaining and rewriting, Learn mode and DTLS remain open. Verify real Wintun, DCO, routes, NRPT, helper service operation and every sign-in type on a test machine with a real gateway.
- **Monitoring** — Recent destinations cover established IPv4 TCP connections only. Routing applies to an IP, which may serve several sites. Active latency measurements would need a per-VPN target. The chart currently reports sample freshness.

## Current capabilities worth preserving

- Each managed Fortinet SSL VPN gets a WSL network namespace, its own PPP interface, routing and DNS. Windows applications reach the planned networks through ordinary routes.
- The planner partitions partially overlapping networks, translates only the conflicting portion and preserves host bits. It reserves aliases across reconnects and reports conflicts when an old alias becomes unavailable.
- The DNS relay rewrites eligible IPv4 answers to the correct aliases. Windows hosts entries take precedence. Split DNS and the ordered fallback chain keep different networks usable together.
- Manual route decisions take priority over learned routes. Connected sessions can adapt to changed routes. Only one managed VPN can carry full or learn mode at a time.
- The app prompts for certificate approval, passwords, MFA codes and browser SSO. A new gateway leaf requires user review. The existing session flow keeps passwords out of configuration and session files.

See the [desktop guide](guide.md), [planner](../src-tauri/src/planner.rs), [controller](../src-tauri/src/desktop.rs), [WSL session](../src-tauri/helpers/session.sh) and [DNS relay](../src-tauri/helpers/dns.py).

## Reference projects

The four shallow clones are in the sibling directory `../VPNRelay-references/`. The GitHub links below pin the reviewed revisions so they remain usable outside this checkout.

| Project and revision | Main lesson | Constraint | License at review |
|---|---|---|---|
| [Fortix · 57cfdd2](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/README.md) | Native Windows FortiGate client, tray, credentials and recovery | Windows backend supports password authentication. Conflicting VPN routes require exclusions. | [GPL v3](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/LICENSE) |
| [t-forward · 2496afc](https://github.com/Asimatasert/t-forward/blob/2496afc09dd42dbe34f5b96f16872142e12a56df/README.md) | Isolated tunnels, topology, traffic and event inspection | Access through published local ports differs from VPNRelay’s subnet routing. | [MIT](https://github.com/Asimatasert/t-forward/blob/2496afc09dd42dbe34f5b96f16872142e12a56df/LICENSE) |
| [pterodapter · ce94621](https://github.com/zlogic/pterodapter/blob/ce9462115787e9bac9caed680f62effe6b83ff7e/README.md) | Rust Fortinet transport, SAML, PPP and DNS translation | Its documented Windows setup uses WSL and IKEv2. | [Apache 2.0](https://github.com/zlogic/pterodapter/blob/ce9462115787e9bac9caed680f62effe6b83ff7e/LICENSE) |
| [Wayfork · 772b923](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/README.md) | Tray interactions, recent hosts, routing actions and traffic attribution | Its routing engine supplies flow metadata that VPNRelay currently lacks. | [GPL v3](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/LICENSE) |

These designs can guide independent implementations. Review the applicable license and distribution requirements before incorporating source code or bundled binaries.

### Fortix

Fortix separates the unprivileged desktop app from the Windows service that manages adapters, routes and DNS policy. It records ownership before making changes and checks that objects still match before removing them. Its Wintun loader verifies the DLL and tracks adapter identity. These patterns are useful for native recovery and coexistence with other clients. [Windows architecture](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/docs/windows.md) · [Wintun lifecycle](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/internal/tun/wintun_windows.go)

The desktop app reads a saved password for the current challenge and holds a newly entered password in memory until the matching attempt connects. A failed or superseded attempt discards the candidate. A store failure leaves the connection usable. The credential identity includes the profile, gateway, port and username. [Credential store](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/windows/Fortix.App/Native/CredentialManagerStore.cs) · [Sign-in lifecycle](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/windows/Fortix.App/ViewModels/AppViewModel.cs#L725) · [Account identity](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/internal/secrets/secrets.go#L161)

Other ideas include startup preferences, aggregate tray status, automatic reconnection and shareable profiles stripped of credentials. Fortix’s native transport shows how PPP control traffic and packet data can share a TLS connection. [Native packet transport](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/internal/native/pump.go) · [PPP state machine](https://github.com/avhn/fortix/blob/57cfdd2e32d943a2d6e23feeea8d92defaa6776b/internal/ppp/machine.go)

### t-forward

Each tunnel runs inside an isolated container. Its web panel offers a topology map, a tree and a detail pane for the selected item. Per-tunnel throughput comes from successive network counter samples. The event stream updates the panel as tunnel state changes. [Panel implementation](https://github.com/Asimatasert/t-forward/blob/2496afc09dd42dbe34f5b96f16872142e12a56df/web/panel/index.html) · [Statistics loop](https://github.com/Asimatasert/t-forward/blob/2496afc09dd42dbe34f5b96f16872142e12a56df/web/docker.go#L502) · [Event stream](https://github.com/Asimatasert/t-forward/blob/2496afc09dd42dbe34f5b96f16872142e12a56df/web/sse.go)

The most transferable interaction is selecting a network or host and seeing its path, status and usable address alongside the tree. VPNRelay can populate this from its existing inventory, planner and observed destinations. [Tree view screenshot](https://github.com/Asimatasert/t-forward/blob/2496afc09dd42dbe34f5b96f16872142e12a56df/docs/tree-view.png) · [Topology reference](https://github.com/Asimatasert/t-forward/blob/2496afc09dd42dbe34f5b96f16872142e12a56df/docs/panel.svg)

### pterodapter

The Rust Fortinet code handles a browser SAML callback, establishes a tunnel, negotiates PPP, exposes assigned addresses and DNS servers, and reads and writes IP packets. The surrounding application forwards those packets through IKEv2 or an Ethernet gateway. It also demonstrates suffix-specific DNS64 and NAT64 translation. [Fortinet implementation](https://github.com/zlogic/pterodapter/blob/ce9462115787e9bac9caed680f62effe6b83ff7e/src/fortivpn/mod.rs) · [PPP](https://github.com/zlogic/pterodapter/blob/ce9462115787e9bac9caed680f62effe6b83ff7e/src/ppp.rs) · [Windows split routing](https://github.com/zlogic/pterodapter/blob/ce9462115787e9bac9caed680f62effe6b83ff7e/docs/windows-split-routing.md)

The Rust packet interface is the part to investigate for a Windows-native prototype. Its IPv6 translation approach is a useful comparison with VPNRelay’s existing IPv4 alias leases. Windows integration, authentication coverage and equivalence with the existing trust model require separate validation.

### Wayfork

Wayfork keeps multiple tunnels available and assigns traffic by domain, application, IP or CIDR. Its Windows tray handles activation and a separate native context menu. The dashboard combines rates, latency sparklines, recent hosts and quick routing actions. [Tray controller](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/windows/app/lib/app/services/tray_controller.dart) · [Dashboard](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/windows/app/lib/app/ui/pages/dashboard_page.dart) · [Tray screenshot](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/docs/screenshots/windows/tray.png)

The service samples sing-box connections, associates them with an exit and calculates deltas from cumulative counters. Its recent list keeps default-route domains, deduplicates by host and retains the most recent process. It filters out literal addresses and several local suffixes. VPNRelay users need both internal names and literal IPs. [Recent host collection](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/windows/service/internal/core/recent.go) · [Recent filters](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/windows/app/lib/core/app/recent_filter.dart) · [Traffic accounting](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/windows/service/internal/core/traffic.go) · [Route via action](https://github.com/fosteev/Wayfork/blob/772b92328a653ad3e69a572094b3c2963fb3c926/windows/app/lib/app/model/app_model_features.dart#L60)

## Proposed desktop experience

### Optional password storage

Add an **unchecked, per-connection checkbox** to both **Add connection** and the existing VPN’s **Settings** tab. Both surfaces use the same [ConnectionForm](../src-tauri/src/desktop/ui/connection_form.rs). Show it for **Password + code** and hide it for **Browser (SAML)**.

> ☐ Remember password in Windows Credential Manager  
> Save after the next successful sign-in on this PC.

1. Store the preference with the profile. Keep the password in the signed-in user’s Windows Credential Manager. Use a generic credential with local-machine persistence so the same Windows user can reuse it on this PC.
2. Bind the credential to a stable connection identity, gateway, port and username. Separate development and installed profiles. The reusable `vpnN` slot alone is insufficient. When the username is blank, resolve it before looking up credentials.
3. After certificate approval, have Rust answer only a recognized account-password challenge for the current attempt. The existing `Prompt.secret` flag controls masking and can also describe a PIN or passphrase. Use an explicit challenge type for autofill.
4. Try the stored password once. If it is rejected or unavailable, return to manual entry. Ask for OTP and MFA codes every time. Keep SAML tokens and one-time codes out of the credential store.
5. Save a newly entered password only when that same attempt reaches Connected. Discard pending values on failure, cancellation, timeout or replacement. Report a save failure separately from the VPN connection result.
6. Offer **Forget saved password**. Remove the old credential when the user disables saving, deletes the profile, switches authentication method or changes account identity. Keep secrets out of logs, exports, session files and UI snapshots.

Implementation references include the [prompt parser](../src-tauri/src/desktop.rs#L412), [Windows credential structure and persistence](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw) and [CredReadW](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credreadw).

### System tray and connection controls

- **Left-click** opens a compact dashboard anchored to the tray icon. Each row shows the profile colour, status, active mode, rates and a small graph. An authentication request should bring the right profile into focus.
- **Right-click** opens a native menu with connect, disconnect, reconnect, open dashboard, settings and quit. Distinguish hiding the window from explicitly disconnecting and quitting.
- Show a clear aggregate state for disconnected, connecting, connected, needs input and degraded. Distinguish an idle tunnel from a failed health check.
- Offer **Start with Windows**, **Start minimized** and **Close to tray** independently. Keep the controller and prompt relay running while the main window is hidden.
- Add optional connection groups for a customer or environment. Show individual successes, conflicts and pending sign-ins when connecting a group. Respect the single full-tunnel limit and SAML callback-port ownership.
- Support bounded retries for transient failures. Pause for failed credentials, MFA or certificate review. A user-initiated disconnect cancels retries.

Tauri 2 provides native tray events and menus through the `tray-icon` feature. A small owned React window can host the richer dashboard. Reuse the controller’s session state and the existing English and Spanish localization flow. [Tauri system tray](https://v2.tauri.app/learn/system-tray/) · [Desktop setup](../src-tauri/src/desktop.rs#L1972) · [UI translations](../src-tauri/src/desktop/ui/i18n.rs)

### Traffic graphs and connection health

Sample cumulative receive and transmit bytes about once per second while a session is active. Compute rates from byte deltas divided by actual elapsed time. Start a new baseline when the interface changes or counters reset. Show missing samples as gaps and measured idle periods as zero.

| Surface | Proposed information |
|---|---|
| Tray | Current download and upload rates, 60-second history, status and latency |
| Traffic tab | Longer history, session totals, uptime and per-VPN comparison |
| Network tree | Live throughput per tunnel, with optional activity indicators |
| Diagnostics | Last successful health check, failed connection attempts and retry action |

For WSL, sample `vr-tunnel` counters inside each active namespace through a persistent helper. Avoid launching a new WSL process every second. For Windows-native tunnels, use the adapter identity and `GetIfEntry2` to read `InOctets` and `OutOctets`. Keep latency measurements separate from throughput. A split-only VPN may need an internal health target. [Windows interface statistics](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2) · [GetIfEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2)

### Recent destinations and Route via

Offer an optional in-memory list covering the last five minutes. Show the hostname when known, destination IP, application, last-seen time and current path. Include internal addresses, literal IPs and aliases. Allow users to clear the list or hide a row. Keep this activity separate from persistent route learning.

| Example destination | Application | Current path | Suggested action |
|---|---|---|---|
| `docs.example.com` | Edge | Direct | Route the resolved IP through Office for this session |
| `10.42.0.18` | Remote Desktop | Office | Show the equivalent Lab alias |
| `172.30.0.18` | Terminal | Lab | Inspect the original IP and mapping |
| `198.51.100.27` | Terminal | Direct | Route through an eligible VPN or keep direct |

**Observation.** The current [learning collector](../src-tauri/helpers/learn.py) sees selected private destinations entering a VPN in Learn mode. Direct Windows traffic needs a Windows-side observer. [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable) can supply TCP endpoints and process IDs. Correlate with recent DNS answers where reliable. A DNS lookup alone does not establish that an application connected. Short-lived TCP flows, UDP, encrypted DNS, shared hosting and cached answers limit attribution.

**Routing.** Begin with temporary IPv4 `/32` rules for new connections, with **Undo** and an explicit **Save permanently** action. Preview which VPN can actually route the destination. Where supported, offer **Keep direct** and **Inspect route**. A public IP rule can affect several sites. Explain that scope before applying it. Exact per-domain or per-application routing requires additional traffic handling.

**Collision example.** Office and Lab both contain `10.42.0.18`. Office owns the direct route and Lab has alias `172.30.0.18`. Choosing Lab should show the usable alias, a copy action and **Show mapping**. An existing Remote Desktop connection to the Office address stays on Office.

**Implementation detail.** The current [edit_range](../src-tauri/src/desktop.rs#L1195) action persists changes and can remove overlapping exclusions when pinning a range. Keep session-only choices separate from manual preferences. Use the planner and wait for route acknowledgements before displaying success. A route excluded from one VPN may still follow another VPN’s default.

### Network tree, topology and diagnostics

Keep the existing [address map](../src-tauri/src/desktop/ui/address_map.rs) for CIDR planning. Add a tree for finding a host and a topology view for tracing its path.

- Expand **Windows → VPN → subnet → observed host**. Selecting a host opens a detail pane with the original address, usable alias, conflict owner, DNS source and route origin.
- Search by profile, hostname, IP, alias or tag. Support bookmarks, friendly host names and tags such as Production, Customer and Development.
- Add copy actions for original and translated addresses. Use optional motion proportional to measured throughput.
- Provide a unified event console with connection, authentication, routing, DNS and error filters. Include a selected-VPN-only filter and pause control.
- Add **Where does this destination go?** Show the matching rule, actual installed route, DNS resolver, translation and any blocked or unacknowledged change. Offer a retry or correction from failed connections.

## Native Windows backend for installations without WSL

[Wintun](https://www.wintun.net/) exposes a layer-3 adapter for exchanging IP packets with userspace. A working native Fortinet connection still needs a VPN transport, authentication, PPP, routing, DNS, address translation and cleanup.

Proposed per-connection choices are **Automatic**, **WSL 2** and **Native Windows**. Keep the current WSL path available while the native backend matures. Automatic selection should consider the authentication method and required routing features before connecting.

```mermaid
flowchart TD
    UI[Desktop and tray] --> Controller[Rust controller]
    Controller --> Planner[Shared route planner and alias leases]
    Planner --> WSL[WSL backend]
    Planner --> Native[Native Windows backend]
    WSL --> Namespace[Per-VPN network namespace]
    Namespace --> Client[OpenFortiVPN or future OpenVPN]
    Native --> Adapter[Wintun adapter]
    Adapter <--> Translation[Userspace packet translation]
    Translation <--> Transport[Fortinet TLS and PPP transport]
```

| Capability | WSL baseline | Native investigation |
|---|---|---|
| Password authentication | OpenFortiVPN | Study Fortix’s native transport and PPP |
| SAML | Windows browser callback forwarded into WSL | Evaluate pterodapter’s Rust SAML flow with the existing callback validation |
| MFA | Interactive prompt relay | Implement and verify gateway-specific challenges |
| Overlapping CIDRs | Namespaces and NETMAP | Preserve isolated tunnel identities and bidirectional IPv4 alias mapping |
| DNS | Per-profile Python resolver and Windows NRPT | Native resolver with equivalent split DNS, hosts precedence and answer rewriting |
| Traffic | Per-namespace interface counters available | Windows adapter counters |
| Recovery | Session locks, marker files and owned-route cleanup | Track adapter identity and ownership of routes and DNS rules |

**Suggested proof of concept.** First demonstrate a single split tunnel against a test gateway. Verify the approved certificate fingerprint, authentication, packet exchange, DNS and complete cleanup. Then test two tunnels with identical assigned client addresses and overlapping remote subnets. Confirm return traffic and alias stability before expanding to live replanning, full mode or learn mode.

The current Fortinet trust model requires an approved leaf and an empty CA store. Preserve equivalent strict pinning and explicit review on certificate changes. Keep the existing guards against capturing a gateway’s own transport or taking over another VPN’s full tunnel.

## Suggested implementation order

Effort estimates are relative and reflect the source review.

| Priority | Feature | Effort | First useful outcome |
|---|---|---|---|
| 1 | Optional Credential Manager integration | Low–medium | Save after successful sign-in and forget per account |
| 2 | Tray and startup preferences | Low–medium | Manage sessions and answer prompts with the main window hidden |
| 3 | Traffic graphs and uptime | Medium | Per-tunnel rates, history and totals |
| 4 | Recent destinations and Route via | Medium–high | Temporary host rules, collision feedback and undo |
| 5 | Network tree, topology and diagnostics | Medium | Find a host and explain its effective route |
| 6 | Automatic reconnection and groups | Medium | Recover from transient drops and start related profiles together |
| 7 | OpenVPN support | High | A second VPN type using the existing WSL isolation model |
| 8 | Native Windows backend | Very high | A verified WSL-free split tunnel, followed by overlap and authentication parity |

OpenVPN was the existing protocol roadmap’s next step. This proposed order puts the requested desktop features first. The native transport experiment can proceed independently of the tray and traffic work.

## Naming options

“Relay” can suggest a forwarding service or proxy. A desktop manager for several simultaneous VPNs benefits from a name that suggests routing, visibility or coordination.

| Candidate | Rationale |
|---|---|
| **VPN Mosaic** | First choice. Fits the existing colour-coded connections and network map. |
| **TunnelGrid** | Strong technical name for a topology-focused app. |
| **VPN Junction** | Describes several connections managed from one place. |
| VPN Switchboard | Emphasizes control over multiple active connections. |
| VPN Loom | Short and distinctive, with a connection-weaving metaphor. |
| Tunnel Atlas | Emphasizes network mapping and visibility. |
| VPN Shelf | Suggests a lightweight utility for saved connections. |
| VPNMax | Short and familiar. An existing consumer VPN uses a similar name. [Google Play listing](https://play.google.com/store/apps/details?id=com.technosofts.vpnmax) |

The concept used **VPN Mosaic** as a working name. The shortlist reflects preliminary web searches. Trademark and domain availability remain open.

## Other related work

- [TunnelDeck](https://github.com/iagodpassos/TunnelDeck) manages several VPN protocols on macOS and Linux, with per-profile routes and split DNS. It refuses overlapping connections.
- [Tailscale 4via6](https://tailscale.com/docs/features/subnet-routers/4via6-subnets) assigns site-specific IPv6 prefixes to overlapping IPv4 networks.
- [pfSense’s OpenVPN recipe](https://docs.netgate.com/pfsense/en/latest/recipes/openvpn-nat-subnets-conflict.html) uses manually configured one-to-one mappings at gateways.
- [NetBird’s route selection guide](https://docs.netbird.io/manage/network-routes/overlapping-routes) describes choosing one conflicting route. Its [subnet mapping discussion](https://github.com/netbirdio/netbird/discussions/8067) also presents a NETMAP approach similar to VPNRelay’s.
