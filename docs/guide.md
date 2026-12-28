# VPNMosaic user guide

VPNMosaic manages Fortinet SSL VPN and OpenVPN connections on Windows. Each runs in a separate WSL 2 network namespace or on its own Windows adapter. It reads the live Windows and WSL routing tables, previews the ranges each tunnel will expose, and shows the original CIDR, usable alias, and conflicting route. Refreshing the preview does not install routes.

## Develop without reinstalling

Install a current stable Rust MSVC toolchain, Visual Studio C++ Build Tools and Node.js (project checks and installer). In the default WSL distribution, install OpenFortiVPN, iproute2, iptables with NETMAP, Python 3, and sudo.

Run `.\dev.ps1` from this folder to open **VPNMosaic Dev**. The first build takes about ten minutes, later ones seconds. Quit the dev app from its tray menu and run the command again after a change. Reconnect a dev-managed tunnel to try changes to its running helper.

The dev window uses separate settings, alias reservations, and session files. It can preview the live routing table while the installed app is connected. Disconnect installed sessions first if you want the dev app to open a live tunnel. WSL namespaces and the Windows routing and DNS policy tables are shared by both apps.

Run `.\dev.ps1 -Test` to test the interface's logic, CIDR planning, DNS, and both managed tunnels without logging into either real VPN. It also runs a simulated browser SSO login, route and DNS auto-detection, and checks the browser callback. `cargo test --manifest-path src-tauri/Cargo.toml --lib -- --ignored` additionally plans a detection report against the live (read-only) route tables. It also runs real OpenVPN clients and servers, which need `openvpn` and `python3-cryptography` in WSL. The managed-tunnel tests run in disposable WSL namespaces and exercise traffic from a simulated Windows host, including replies after each tunnel takes over its default route.

To diagnose a name on the first saved connection, run `.\tools\Test-VpnRelayDns.ps1 -Name host.example` with the actual hostname. Add `-Dev` for dev-managed sessions or `-Profile vpn2` for the second connection slot (slots are numbered in the order connections were added; a removed connection frees its number). The check compares Windows DNS, the relay, and the configured VPN nameservers. The last check uses `dig` from the default WSL distro's `dnsutils` package.

Build a Windows installer with `.\dev.ps1 -Installer` when you need to distribute a build.

`.\dev.ps1 -Clean` frees disk space. It keeps the newest installer and removes older ones, along with the incremental build cache and `__pycache__`. Add `-Deep` to also run `cargo clean`; the next build then takes several minutes.

The app cleans up after itself. If a VPN helper crashes or is killed, the session is marked as ended within a few seconds. Its WSL namespace, routes and firewall rules are removed. The next connection, which already asks for elevation, removes the Windows routes and DNS rules it left. A check also runs every 5 minutes. A session whose helper is still running is never touched.

## Install

**Upgrading from VPNRelay** — Quit the old app from the tray before starting VPNMosaic. Windows lists them as separate products. If you uninstall VPNRelay, leave the option to delete application data unchecked. Both versions use the same local settings. VPNMosaic recognizes existing Credential Manager entries and saves new passwords under its own name.

**Upgrading to 0.9** — Connections, groups, aliases, preferences and saved passwords carry over. Bookmarks and the theme do not: earlier versions kept them in the browser component the app no longer uses. Choose the theme again under **Settings** and add your bookmarks again.

The installer asks:

- **Who it is for.** *Only for me* installs under your user profile; every connection then asks Windows for approval. *Anyone who uses this computer* installs under Program Files (administrator rights) and allows the helper service.
- **Components.**
  - **WSL 2 backend** starts unchecked unless the current Windows user has a registered WSL 2 distribution. You can still select it to set up WSL. VPNMosaic uses the default distribution, so make sure the default is WSL 2. Each VPN gets a separate namespace with address translation, Learn mode and the DNS relay. The installer offers to install missing Linux packages for the selected VPN types.
  - **Native Windows backend** runs without WSL. Fortinet uses the bundled Wintun driver. OpenVPN requires a separate OpenVPN Community installation. Address translation and Learn mode require WSL 2.
  - **Helper service** (all-users installs only): a Windows service that starts sessions without the approval prompt. It runs as Windows, only starts VPNMosaic's own files from Program Files, and only for the VPNMosaic app of that installation. Standard (non-administrator) users still get the prompt for WSL 2 sessions.

Run the installer again to change the components. Each connection picks its backend in **Runs on**.

## Add an OpenVPN connection

1. Choose **Add a VPN → OpenVPN** and select **Runs on**.
   - **WSL 2** requires OpenVPN 2.6 or later in the default Linux distribution. The installer offers the distribution's `openvpn` package. Check its version on older distributions.
   - **Native Windows** requires [OpenVPN Community](https://openvpn.net/community-downloads/) 2.7 x64, including its DCO driver, `openvpn.exe` and `tapctl.exe` in the standard Program Files OpenVPN bin directory. VPNMosaic requests Windows approval on every native OpenVPN connection, including installations with the helper service. Each session creates a dedicated DCO adapter and removes it when finished.
2. Select **Choose .ovpn file**. Review the imported servers, port and transport. Use a trusted local profile and keep it in place. VPNMosaic stores the path, SHA-256 file digest and connection metadata. If the file changes, choose it again in the connection settings. The original file may contain private keys, so protect it with appropriate file permissions.
3. If prompted, provide a username now or on connection. Saving the account password in Windows Credential Manager is optional. Leave gateway detection on to pick up server routes and classic pushed DNS options. Save, review the routes and connect.

### What a profile can contain

- **Servers**: up to 16 IPv4 TUN servers over UDP or TCP. VPNMosaic tries them in order, or shuffled with `remote-random`, and moves on when one doesn't answer within about 15 seconds.
- **Server verification** (required): an inline CA plus `verify-x509-name <server-CN> name`, or a SHA-256 `peer-fingerprint`. Obtain those values from the VPN administrator. The file digest only detects local edits.
- **Sign-in**: `auth-user-pass` without a filename, an inline client certificate and private key, or both. If the key is encrypted, VPNMosaic asks for its passphrase on every connection and never saves it.
- **Codes and browser sign-in**: `static-challenge` codes, codes the server asks for after the password, and sign-in pages, which open in your browser. Only `https` pages are opened.

Inline TLS keys are supported. VPNMosaic builds a restricted configuration from the approved options and sends it through pipes. It rejects external file references, scripts, plugins and unrecognized directives. TAP and IPv6 aren't supported. Add manual routes in VPNMosaic instead of specifying local route commands in the file.

The native path reads routes and DNS from OpenVPN's pushed configuration and applies the VPNMosaic plan. The WSL path uses the namespace's tunnel routes and reachable DNS servers. The native adapter and real Windows route and DNS changes still need live validation.

## Add a Fortinet connection

1. A fresh install starts with an empty connection list. Click **Add connection** and enter a name, gateway URL or hostname, port, and username. Routes and DNS pushed by the gateway are used automatically (see [Automatic routes and DNS](#automatic-routes-and-dns)). Add ranges only for networks the gateway doesn't push. Passwords, MFA codes and a blank username are asked in the app's **Session** tab for each session; nothing opens a terminal. Nothing is stored unless you choose **Remember password** (see [Saved passwords](#saved-passwords)).
2. Stop any standalone VPNMosaic script before starting managed sessions. Use one client per gateway. A separate VPN in FortiClient can coexist with a VPNMosaic session.
3. Check the **Routes** tab and click **Connect**. On the first connection or after certificate rotation, compare the presented SHA-256 fingerprint with one verified by your VPN administrator. Choose **Trust and connect** once they match. VPNMosaic remembers that exact certificate for the saved gateway and asks again when the leaf changes.
4. Approve Windows elevation and answer the gateway's questions in the app. The **Log** tab shows the VPN client's output. OpenFortiVPN requests a typed MFA code when the gateway offers FortiToken Mobile push. For a direct route, use the original address. For a translated CIDR, use the alias prefix with the original host bits.
5. Disconnect from the app to release the Windows routes and shut down the corresponding WSL namespace.

The app preserves the original destination wherever the route inventory allows it. It partitions partially overlapping networks, allocates same-size alias prefixes only for their conflicting portions, and reserves those aliases in the app's local data. If a reserved alias later collides, the plan reports it as blocked. Reassigning it is a separate action. A temporarily unambiguous original range can use a direct route while its previous alias stays reserved.

Managed profiles use separate Linux network namespaces, with their own PPP links and scoped NAT rules. Windows routes are installed after the tunnel has an IPv4 route for the planned destinations. The Windows route helper rechecks for overlaps after authentication. IP aliases can affect TLS identity and applications that advertise literal IPs. For ESXi, use a certificate-valid hostname where available and verify any console connection independently of the web page.

## Saved passwords

For **Password + code** sign-in, **Remember password in Windows Credential Manager** is an unchecked option on each connection (new connection and its **Settings** tab).

- The password is saved only after an attempt in which you typed it reaches **Online**. A failed, cancelled or replaced attempt discards it. If saving fails, the connection still works and the **Session** tab says so.
- It is a generic credential of your Windows user, persisted on this PC only, named `VPNMosaic/<installation>/<connection key>/<gateway>:<port>`. The username is stored with it and checked before use, so a password saved for one account is never sent for another. The dev and installed apps keep separate entries.
- On the next sign-in VPNMosaic answers only the account password prompt, once. If the gateway asks again, or the attempt fails, the next attempt asks you instead. MFA codes, SAML tokens and new or expired passwords are never saved.
- **Forget saved password** on the **Settings** tab removes it. Turning the option off, switching to browser sign-in, changing the gateway, port or username, or removing the connection removes it too.

## Reconnection

**Reconnect after an unexpected drop** is an unchecked option on each connection. You can change it while connected.

- VPNMosaic tries up to six times, waiting from 5 seconds to 5 minutes between attempts, and restores the tunnel mode you were using. While the gateway can't be reached, for example after the PC sleeps, it checks again every minute for about an hour without using up attempts.
- An attempt that needs you (a code, a browser sign-in or Windows approval) is made once. If nobody completes it, reconnection pauses and the **Session** tab says so.
- It also pauses if the saved password is refused, or if the gateway certificate changed. VPNMosaic never accepts a new certificate by itself: choose **Connect** to review it.
- **Stop reconnecting**, **Connect** and **Disconnect** all end it.

## Groups

The **Groups** page connects several VPNs one after another, in the order you ticked them. Each member goes through the normal connection: its sign-in questions and certificate review come up as usual, and the next one waits until it's finished. Members already online are skipped. **Stop connecting** keeps the ones already connected; **Disconnect group** ends them all. Keep the main window running until the group is connected.

## Overview and Events

![Overview with simulated traffic and three VPNs sharing the WSL 2 node](overview-0.9.png)

With saved connections, VPNMosaic opens on **Overview**. Select **Combined traffic** or one online VPN, choose one or five minutes, then hover over the graph to read both rates. With the graph focused, use the arrow keys to step through samples or Home and End to jump to the oldest and newest samples. A gap means a measurement is missing.

In **Network topology**, native VPNs connect directly to Windows. VPNs using WSL share a **WSL 2** node. Click a VPN name for its session or its range count for **Routes**, including address translations and conflicts. With more than four VPNs, filter by name or gateway. The moving lines indicate traffic and respect reduced motion.

**Events** shows up to 300 recent changes observed by the main window. Filter by connection or event type. **Pause** freezes the view while new entries arrive. **Resume** displays the latest entries. This in-memory list resets on window reload and excludes prompt answers.

## Notification area, startup and traffic

VPNMosaic has an icon in the Windows notification area:

- **Left-click** opens a compact dashboard: each connection with its state, mode, uptime, current rates and the last minute of traffic, and Connect, Disconnect or Answer buttons. Connect opens the main window, where the plan and certificate checks run as usual.
- If recent destinations are enabled, the dashboard also shows up to five. Choose **Route via** beside a destination to review its IP and change its route from the tray. Changes apply to new connections to that IP.
- **Right-click** opens a menu: open the window, connect or disconnect each connection, answer a sign-in question, disconnect all, settings and quit. The tooltip summarizes how many VPNs are online, connecting, waiting for input or failed.
- **Quit** with VPNs still connected asks first and disconnects them.

Closing the window keeps VPNMosaic in the notification area: sessions and sign-in prompts keep working while it is hidden. Quit from the tray menu. Under **Settings** → **Windows**: **Start with Windows** (a per-user Run entry) and **Start minimized in the notification area**; the same section says whether the helper service is running. Launching VPNMosaic again brings the running instance back.

The **Session** tab of a connected VPN shows its traffic: download and upload rates, the last five minutes, totals for the session and uptime. The rates come from the counters of the session's relay interface in WSL, sampled once per second by the running helper (no extra processes). A gap in the graph means no sample arrived; a measured idle period is zero. When samples stop for a few seconds, the session is flagged as possibly stuck.

## Destinations and Route via

The **Destinations** page answers **Where does this destination go?** for an IPv4 address or a host name (resolved with Windows' own resolver and split DNS rules):

- the connection that carries it, or **Direct**, from Windows' installed route; the matching planned range, its origin and alias; and which VPN's split DNS answers the name;
- when VPNs overlap, the same host as every other connection reaches it, with copy buttons. For example, if Office and Lab both have `10.42.0.18` and Office owns the direct route, Lab shows its alias (such as `172.30.0.18`).

**Route via** sends one address through a connected VPN using a temporary `/32`. **Keep direct** keeps an address off the Split VPN that carries it. Both choices apply to new connections and end when the VPN disconnects. A public IP address can serve several sites.

Choose **Delete mapping** in the address map, the destination inspector, the tray, or **Routes → Overrides** to remove a temporary choice immediately. The normal route plan takes over, including any saved or gateway-provided range covering the address. **Save permanently** converts the choice into an Always route or Never route override.

**Recent destinations** lists, while a VPN is connected, the IPv4 TCP destinations Windows applications connected to in the last five minutes: name (when a VPN's DNS relay answered it), address, application, path and when it was last seen. It reads the Windows connection table every 2 seconds and is kept in memory only. Hide rows, clear the list, or turn it off in **Settings**. UDP and very short connections may not appear. The **Network tree** groups ranges and recently seen hosts under each VPN, with search.

Search recent destinations by application, VPN, name or address. After inspecting a host, choose **Add bookmark** to save the query with an optional friendly name and tags. Bookmarks are saved with the app's settings and stay even if you clear recent destinations. Use **Edit bookmark** → **Remove** to delete one.

Each bookmark shows the VPN carrying its traffic or **Direct** when no managed VPN handles it. While Destinations is open and a VPN is connected, VPNMosaic checks routes every five seconds and refreshes saved hostnames through Windows DNS once a minute. **Unknown** means the lookup failed.

## Native Windows backend for Fortinet

Choose **Runs on** → **Native Windows** on a connection. VPNMosaic then signs in itself (password and one-time code, or browser SAML), checks the gateway certificate against the approved fingerprint exactly like the WSL backend, and carries the tunnel over a Wintun adapter named `VPNMosaic vpnN`:

- the planned ranges become routes on that adapter; the gateway's split DNS becomes Windows DNS rules (NRPT) pointing at the VPN's DNS servers;
- **Full** adds two half-default routes and keeps the gateway itself on your normal connection; **Learn** needs WSL 2;
- the adapter, its routes and its DNS rules disappear on disconnect, and the adapter also when the session process ends unexpectedly; the leftover cleanup removes any DNS rule left behind;
- a range that collides with an existing route needs an address alias, which only WSL 2 provides: connecting is refused with an explanation instead.

With the helper service, native sessions start without a prompt; otherwise Windows asks once per connection.

## Automatic routes and DNS

**Use routes and DNS pushed by the gateway** is on by default for each connection. After sign-in, VPNMosaic reads what the FortiGate pushed:

- **Routes**: the split-tunnel networks that OpenFortiVPN installs on the tunnel. If the gateway reports nested ranges, VPNMosaic routes the broadest one. Default, loopback, link-local, multicast, and ranges broader than `/8` are ignored.
- **DNS**: the gateway's nameservers and search domains. OpenFortiVPN writes them to a private `resolv.conf` in the tunnel's own mount namespace, so the WSL resolver is never changed. VPNMosaic keeps only servers that the tunnel routes. Search domains become split-DNS suffixes. DNS detection requires OpenFortiVPN with `--use-resolvconf`.

VPNMosaic plans the detected values the same way as manual ones: it translates only the colliding portion of a range and keeps aliases stable. It then installs the Windows routes and NRPT rule. The detected values are saved with the connection, so the next preview shows them before you connect. Keep VPNMosaic open while connecting. The tunnel waits up to a minute for the plan and doesn't expose any route until it gets one.

Manual settings complement detection:

- **Always route** ranges are routed together with the detected ones. **Never route** ranges are kept off the VPN even if pushed or learned. Both can be changed on the **Routes** tab while connected.
- On the **DNS** tab, extra suffixes are added to the pushed ones. Your DNS servers replace the pushed servers.
- A suffix configured by hand on another connection stays with that connection. If two active VPNs push the same suffix, the first one connected keeps it.

Clear the option to use only the manual settings, as in previous versions.

## Off, split, full, and learn modes

A connected profile shows whether the gateway offers a full or a split tunnel, and lets you choose what Windows sends through it:

| Mode | Windows routes | DNS |
|---|---|---|
| **Off** | None: the VPN stays connected but carries no Windows traffic | Windows' own DNS |
| **Split** (default on every connect) | Planned routes only (detected + manual) | Configured suffixes only |
| **Full** | Everything, via `0.0.0.0/1` and `128.0.0.0/1` to WSL | All names, via a catch-all NRPT rule to the VPN's DNS relay |
| **Learn** | As Full | As Full, and records what you use |

**Off** pauses a VPN without signing in again. Choose another mode to resume. Connections opened through the VPN break when you switch it off. The gateway may end a session that stays idle; **Keep alive** helps to prevent that.

Learning is automatic and applies live, also in Split:

- **Routes:** private (and `100.64.0.0/10`) addresses the VPN actually routes, seen in traffic (Learn) or in answers for the VPN's DNS domains (any mode). An address used 3+ times becomes a `/24`; three busy `/24`s in one `/16` merge into the `/16` when nothing else lives there. When another VPN or network later claims part of that `/16`, it splits back into the used `/24`s. Ranges the VPN doesn't route are dropped.
- **Your overrides win.** On the **Routes** tab, **Keep** pins a learned range and **Exclude** keeps one off the VPN. Remove an override to let learning decide again.
- **DNS domains:** internal names seen on the VPN are offered on the **DNS** tab; add the ones you want.

The **Address map** shows each private block as a ruler: a lane for each VPN, its aliases, and Windows/other VPN routes, so nearby and overlapping ranges are visible. Click a segment to zoom to its `/16` and `/24`. Public services that the VPN unlocks by source address aren't learned. Add those as `/32` ranges, or keep that VPN on Full.

### Living with FortiClient and other VPNs

When no VPNMosaic session is active, the app doesn't start WSL or change Windows. If another VPN takes the whole internet route (full tunnel), VPNMosaic refuses Full/Learn and falls back to Split within seconds. Split sessions keep translating ranges that collide with the other VPN. If a crash left VPNMosaic routes or DNS rules behind, the app lists them; **Remove** asks for admin and cleans only those.

Only one VPN can be in Full or Learn mode at a time. Each session keeps a `/32` route to its own gateway through the physical uplink, so a full tunnel never captures any VPN's transport. Inside WSL, full mode uses per-profile policy routing (table `21000 + 10·N` for slot N: 21010, 21020, ...). Traffic from Windows that only the WSL default route covers goes to that profile's namespace, while WSL's own addresses and other profiles' routes keep using the main table. WSL's own internet traffic leaves through the VPN while it's in Full or Learn mode.

## Browser sign-in (SAML / IdP)

Use this for gateways that open a browser to sign in, such as FortiClient profiles with "external browser" SAML login.

1. Under **Add connection**, set **Authentication** to **Browser SSO (SAML)**. Set **Browser callback port** to the port configured on the FortiGate. FortiGate defaults to `8020`, the same port FortiClient uses. You don't need a username.
2. Click **Connect** and review the gateway certificate as usual. Approve Windows elevation and any `sudo` prompt in the WSL window.
3. VPNMosaic opens `https://<gateway>:<port>/remote/saml/start?redirect=1` in your default Windows browser. Sign in with the identity provider. The IdP redirects the browser to `http://127.0.0.1:<callback port>/?id=…`, and VPNMosaic receives the redirect on Windows loopback, without administrator rights.
4. OpenFortiVPN waits with `--saml-login=<callback port>` inside the profile's namespace, and VPNMosaic delivers the session ID to it there. The tunnel comes up and routes are installed as for password logins.

Requirements and limits:

- OpenFortiVPN in WSL must support `--saml-login` (1.20 or newer). VPNMosaic checks this before it starts.
- Only one app can listen on the callback port at a time. Disconnect FortiClient's SAML profile before you connect it in VPNMosaic, and don't run two SAML profiles with the same callback port at once.
- Complete sign-in within 5 minutes. After that, reconnect to get a new session.
- The callback accepts one `GET /?id=…` request with a `Host` of `127.0.0.1` or `localhost` on the callback port. It ignores other requests, and the ID never leaves loopback.

## Split DNS

Set the private DNS suffixes and IPv4 DNS servers on each connection under **Configure DNS**. Use the suffixes and server addresses supplied for that environment. Clear both fields to disable split DNS for a profile.

On managed connect, Windows installs a name-resolution policy rule for the configured domains. A resolver inside that VPN's namespace forwards only its own names, tries the next server in the same profile when a server fails, and maps unsigned IPv4 responses through that profile's aliases. Windows continues to resolve unrelated domains through its existing policy. Use fully qualified private hostnames and the Windows resolver. Browsers or applications that use their own DNS service can bypass Windows split DNS. Signed answers that require translation cannot be safely rewritten. The disconnect helper removes only the DNS rule it created.

WSL applications that use the default distro resolver can follow the same rules through [WSL DNS tunneling](https://learn.microsoft.com/windows/wsl/troubleshooting#networking-considerations-with-dns-tunneling).

Windows-native apps that use the system resolver honor local hosts entries. Keep the fully qualified name in the HTTPS URL so the browser sends the correct hostname to the server. Connect the VPN that routes the address in the hosts entry. If a service address falls inside a translated subnet, use the displayed alias address in its hosts entry. The DNS diagnostic displays the active hosts address and Windows route separately from its direct nameserver queries.

### DNS for other names

Names outside every configured domain go through a chain while no VPN is in Full or Learn:

1. Your system DNS (your Wi-Fi's) answers first. The VPNs never see those names.
2. Only when it has no answer (non-existent, refused, failed or silent) are the enabled VPNs asked, all at once. The first one in your order that answers wins, with its addresses translated as usual.
3. A name the internet says doesn't exist but a VPN answers, such as an internal Active Directory domain, is then sent straight to that VPN until you disconnect. This stops a slow first answer from leaving the name broken in other programs (Burp, Java, CLI tools). To keep the domain permanently, add it from **Seen on this VPN** on the connection's DNS tab.

Set the order and toggles in **Settings → DNS for other names**. Windows lists the system DNS after the chain too, so names still resolve if VPNMosaic or WSL stops. The chain is off while a VPN carries all traffic, and that VPN's DNS answers everything. `nslookup` ignores these rules; test with `Resolve-DnsName` or a browser.

## Language and settings

The installer asks for a language (English or Español). Change it later, together with the theme, the tunnel mode used on connect, automatic learning, recent destinations and the startup and notification area options, under **Settings** in the menu bar.

## Standalone scripts

Set `host`, `port`, and `trusted-cert` in the default WSL distribution's `/etc/openfortivpn/config`. Use the SHA-256 fingerprint approved by your VPN administrator. The script prompts for a username if the config omits it.

Create a local `vpnrelay.local.json` next to the PowerShell scripts with your routes and, if you use the DNS launcher, your VPN DNS servers. Git ignores this file. For example

```json
{
  "networks": ["10.40.0.0/16"],
  "dnsServers": ["10.40.0.53"]
}
```

Run `.\dual_vpn.ps1` for routes or `.\dual_vpn_dns.ps1` to apply the VPN DNS servers too. In WSL, `bash forti_tunnel_dns.sh <DNS-IP> [<DNS-IP> ...]` accepts the DNS servers directly.

## Upgrading from 0.2

Disconnect old sessions and clear any leftovers with your original build. Settings from 0.2 use named slots. To carry them forward, use your original 0.3 build to migrate them and save settings before switching to this build, or recreate your connections in the app.
