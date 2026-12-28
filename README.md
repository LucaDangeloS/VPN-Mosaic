# VPNMosaic

Use several VPNs at the same time on Windows, even when their private networks overlap.

VPNMosaic is a desktop app for Fortinet SSL VPN and OpenVPN. Each connection runs in its own WSL 2 network namespace or on its own Windows adapter, so none of them takes over your network. When two VPNs use the same addresses, it gives one of them an alias range and shows you which address to use.

![Overview with simulated traffic and three VPNs](docs/overview-0.9.png)

## Features

- **Overlapping networks**: translates only the part of a range that collides, and keeps the alias between sessions.
- **Split, full and learn modes**, with split DNS for each VPN. **Off** pauses a VPN's traffic without disconnecting it.
- **Sign-in**: password, one-time codes, client certificates (including encrypted keys) and browser sign-in (SAML / SSO).
- **Strict certificate checks**: you approve a Fortinet gateway's exact certificate; OpenVPN profiles must verify their server.
- **Reconnection** after an unexpected drop, and **groups** that connect several VPNs one after another.
- **Destination inspector**: see which VPN carries an address, or send a single address through another one.
- Notification area dashboard, traffic graphs, and an English and Spanish interface.

## Requirements

- Windows 11
- One of these backends:

| Backend | Fortinet | OpenVPN | Overlapping ranges, learn mode |
|---|---|---|---|
| **WSL 2** | `openfortivpn` 1.20+ | `openvpn` 2.6+ | Yes |
| **Native Windows** | Included | [OpenVPN Community](https://openvpn.net/community-downloads/) 2.7 with DCO | No |

The installer can set up WSL and its Linux packages.

## Install

There are no published releases yet. [Build the installer](#development), run it, and choose the backends. Installing for all users also offers a helper service that starts sessions without a Windows approval prompt each time.

## Usage

1. Choose **Add a VPN** and enter the gateway, or import an `.ovpn` file.
2. Review the planned ranges on the **Routes** tab and select **Connect**.
3. On the first Fortinet connection, compare the certificate fingerprint with the one your VPN administrator gives you.
4. Answer the sign-in questions in the app.

The [user guide](docs/guide.md) covers modes, DNS, OpenVPN profiles, saved passwords and troubleshooting.

## Development

You need stable Rust (MSVC) and Visual Studio C++ Build Tools. Node.js runs the project checks and packages the installer. The tests also need WSL 2 with the packages above, `iptables`, `python3` and `python3-cryptography`.

```powershell
.\dev.ps1              # build and run the dev app, with separate settings
.\dev.ps1 -Test        # run every check and test
.\dev.ps1 -Installer   # build the installer into dist/
.\dev.ps1 -Clean       # remove caches and old installers (-Deep: also all build output)
```

The app is a Rust program: a native interface drawn with [zgui](https://github.com/zortax/zgui), a controller, and PowerShell, Bash and Python helpers. The first build compiles the interface libraries and takes about ten minutes. [AGENTS.md](AGENTS.md) describes the architecture and the rules for changing it.

## Status

VPNMosaic is in active development. The WSL backend is tested against simulated gateways and real OpenVPN servers. The native Windows backend and the helper service still need testing against real gateways.

## License

[MIT](LICENSE). You can use, change and redistribute VPNMosaic as long as you keep the copyright and license notice. The bundled Wintun driver has [its own license](src-tauri/vendor/wintun/LICENSE.txt), and zgui is under [Apache 2.0](src-tauri/vendor/zgui/LICENSE.txt).
