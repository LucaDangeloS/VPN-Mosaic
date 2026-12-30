//! The form of a new or saved connection.

use super::{
    super::*,
    i18n::{t, tf, tr},
    icons::{icon, SHIELD, SLIDERS_HORIZONTAL},
    state::Store,
    widgets::*,
};
use zgui::{
    prelude::*,
    reactive::{spawn_detached, LocalStorage, UnsyncCallback},
};

/// Text fields as typed; the rest as saved.
#[derive(Clone, Copy)]
struct Draft {
    kind: RwSignal<String, LocalStorage>,
    backend: RwSignal<String, LocalStorage>,
    authentication: RwSignal<String, LocalStorage>,
    name: RwSignal<String, LocalStorage>,
    host: RwSignal<String, LocalStorage>,
    port: RwSignal<String, LocalStorage>,
    saml_port: RwSignal<String, LocalStorage>,
    username: RwSignal<String, LocalStorage>,
    networks: RwSignal<String, LocalStorage>,
    excluded: RwSignal<String, LocalStorage>,
    ovpn: RwSignal<Option<crate::openvpn::Source>>,
    auto_detect: RwSignal<bool>,
    keep_alive: RwSignal<bool>,
    remember_password: RwSignal<bool>,
    auto_reconnect: RwSignal<bool>,
}

fn port_number(text: &str) -> Option<u16> {
    text.trim().parse().ok().filter(|port| *port > 0)
}

impl Draft {
    fn new(form: ConnectionForm) -> Self {
        let kind = KINDS.iter().find(|(kind, ..)| *kind == form.kind).map_or("fortinet", |(_, id, ..)| id);
        Self {
            kind: RwSignal::new_local(kind.to_owned()),
            backend: RwSignal::new_local(if form.backend == Backend::Native { "native" } else { "wsl" }.to_owned()),
            authentication: RwSignal::new_local(if form.authentication == Authentication::Saml { "saml" } else { "password" }.to_owned()),
            name: RwSignal::new_local(form.name),
            host: RwSignal::new_local(form.host),
            port: RwSignal::new_local(form.port.to_string()),
            saml_port: RwSignal::new_local(form.saml_port.to_string()),
            username: RwSignal::new_local(form.username),
            networks: RwSignal::new_local(form.networks.join(", ")),
            excluded: RwSignal::new_local(form.excluded.join(", ")),
            ovpn: RwSignal::new(form.ovpn),
            auto_detect: RwSignal::new(form.auto_detect),
            keep_alive: RwSignal::new(form.keep_alive),
            remember_password: RwSignal::new(form.remember_password),
            auto_reconnect: RwSignal::new(form.auto_reconnect),
        }
    }

    fn openvpn(self) -> bool {
        self.kind.with(|kind| kind == "openvpn")
    }

    fn native(self) -> bool {
        self.backend.with(|backend| backend == "native")
    }

    fn saml(self) -> bool {
        self.authentication.with(|authentication| authentication == "saml")
    }

    /// OpenVPN profiles with a client certificate only have no username or password.
    fn asks_password(self) -> bool {
        !self.saml() && (!self.openvpn() || self.ovpn.with(|source| source.as_ref().is_some_and(|source| source.password)))
    }

    /// Nothing when a required field is missing.
    fn form(self) -> Option<ConnectionForm> {
        let (openvpn, saml) = (self.openvpn(), self.saml());
        let form = ConnectionForm {
            kind: if openvpn { VpnKind::OpenVpn } else { VpnKind::Fortinet },
            ovpn: self.ovpn.get(),
            backend: if self.native() { Backend::Native } else { Backend::Wsl },
            name: self.name.get().trim().to_owned(),
            host: self.host.get().trim().to_owned(),
            port: port_number(&self.port.get())?,
            username: self.username.get(),
            networks: words(&self.networks.get()),
            authentication: if saml { Authentication::Saml } else { Authentication::Password },
            saml_port: match port_number(&self.saml_port.get()) {
                None if saml => return None,
                port => port.unwrap_or_else(default_saml_port),
            },
            auto_detect: self.auto_detect.get(),
            excluded: words(&self.excluded.get()),
            keep_alive: self.keep_alive.get(),
            remember_password: self.remember_password.get(),
            auto_reconnect: self.auto_reconnect.get(),
        };
        (!form.name.is_empty() && !form.host.is_empty() && (!openvpn || form.ovpn.is_some())).then_some(form)
    }

    /// Another VPN type starts over, except for the name and the options.
    fn reset_gateway(self) {
        self.host.set(String::new());
        self.port.set("443".into());
        self.username.set(String::new());
        self.authentication.set("password".into());
        self.remember_password.set(false);
        self.ovpn.set(None);
    }

    fn take(self, imported: crate::openvpn::Imported) {
        if self.name.with_untracked(|name| name.trim().is_empty()) {
            let path = std::path::Path::new(&imported.source.path);
            self.name.set(path.file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default());
        }
        self.host.set(imported.host);
        self.port.set(imported.port.to_string());
        self.username.set(String::new());
        self.authentication.set("password".into());
        self.remember_password.set(false);
        self.ovpn.set(Some(imported.source));
    }
}

/// The empty form: a password sign-in on the backend this PC has.
pub fn new_form(backend: Backend) -> ConnectionForm {
    ConnectionForm {
        kind: VpnKind::Fortinet, ovpn: None, backend, name: String::new(), host: String::new(), port: 443, username: String::new(),
        networks: Vec::new(), authentication: Authentication::Password, saml_port: default_saml_port(), auto_detect: true,
        excluded: Vec::new(), keep_alive: false, remember_password: false, auto_reconnect: false,
    }
}

/// `locked`: connected; only the live options and the route overrides stay editable.
#[component]
pub fn FormPanel(
    initial: ConnectionForm,
    busy: Signal<bool, LocalStorage>,
    locked: Signal<bool, LocalStorage>,
    on_save: UnsyncCallback<ConnectionForm>,
    #[prop(optional)] on_cancel: Option<UnsyncCallback<()>>,
) -> impl IntoView {
    let store = expect_context::<Store>();
    let draft = Draft::new(initial);
    let picking = RwSignal::new(false);
    let import_error = RwSignal::new(String::new());
    let fixed_now = sig(move || busy.get() || locked.get() || picking.get());
    let openvpn = Memo::new(move |_| draft.openvpn());
    let ready = Memo::new(move |_| !busy.get() && !picking.get() && draft.form().is_some());
    let save = move || if let Some(form) = untrack(move || draft.form()).filter(|_| ready.get_untracked()) {
        on_save.run(form);
    };
    let submit = UnsyncCallback::new(move |()| save());
    let pick_profile = move || {
        picking.set(true);
        import_error.set(String::new());
        spawn_detached(async move {
            match store.run(|_| import_openvpn()).await {
                Ok(Some(imported)) => draft.take(imported),
                Ok(None) => (),
                Err(error) => import_error.set(tr(&error)),
            }
            picking.set(false);
        });
    };
    let installed = move || store.backends.get();
    let tick = move |signal: RwSignal<bool>| (sig(move || signal.get()), UnsyncCallback::new(move |on: bool| signal.set(on)));
    let (auto_detect, set_auto_detect) = tick(draft.auto_detect);
    let (keep_alive, set_keep_alive) = tick(draft.keep_alive);
    let (auto_reconnect, set_auto_reconnect) = tick(draft.auto_reconnect);
    let (remember, set_remember) = tick(draft.remember_password);
    view! {
        column(class = "panel form") {
            row(class = "h2") {{icon(SHIELD, 17)} text {{t("Connection")}}}
            box(class = "form-grid main-grid") {
                Field(label = t("VPN type")) {
                    Pick(value = draft.kind, label = t("VPN type"), disabled = fixed_now,
                        options = fixed(KINDS.map(|(_, id, name, _)| (id.to_owned(), name.to_owned())).to_vec()),
                        on_pick = UnsyncCallback::new(move |_| { import_error.set(String::new()); draft.reset_gateway(); }))
                }
                Field(label = t("Name")) { TextBox(value = draft.name, label = t("Name"), disabled = fixed_now, on_enter = submit) }
                Field(label = t("Runs on")) {
                    Pick(value = draft.backend, label = t("Runs on"), disabled = fixed_now,
                        options = fixed(vec![("wsl".into(), t("WSL 2")), ("native".into(), t("Native Windows"))]),
                        unavailable = sig(move || {
                            let (installed, native) = (installed(), draft.native());
                            let mut missing = Vec::new();
                            if !installed.wsl && native { missing.push("wsl".to_owned()) }
                            if !installed.native && !native { missing.push("native".to_owned()) }
                            missing
                        }))
                }
                if move || openvpn.get() {
                    column(class = "ovpn-import") {
                        row(class = "row") {
                            Btn(class = "ghost", disabled = fixed_now, on:click = move |_| pick_profile()) {{move || t(if picking.get() { "Checking…" } else { "Choose .ovpn file" })}}
                            {move || draft.ovpn.get().map(|source| {
                                let servers = if source.remotes.len() > 1 { format!(" · {}", tf("{n} servers", &[("n", &source.remotes.len())])) } else { String::new() };
                                view! { text(class = "strong") {{format!("{}:{} · {}{servers}", draft.host.get(), draft.port.get(), source.transport.to_uppercase())}} }
                            })}
                        }
                        {move || draft.ovpn.get().map(|source| muted(source.path))}
                        {muted(t("Keep this file in place. It needs inline certificates and a verified server name or fingerprint."))}
                        {move || draft.ovpn.with(|source| source.as_ref().is_some_and(|source| source.encrypted_key))
                            .then(|| muted(t("Its private key is encrypted: the passphrase is asked on each connection.")))}
                        {move || import_error.with(|error| (!error.is_empty()).then(|| alert(error.clone())))}
                    }
                } else {
                    Field(label = t("Gateway"), class = "span-2") {
                        TextBox(value = draft.host, label = t("Gateway"), placeholder = "vpn.example.com", disabled = fixed_now, on_enter = submit)
                    }
                    Field(label = t("Port")) { TextBox(value = draft.port, label = t("Port"), disabled = fixed_now, on_enter = submit) }
                    Field(label = t("Sign-in")) {
                        Pick(value = draft.authentication, label = t("Sign-in"), disabled = fixed_now,
                            options = fixed(vec![("password".into(), t("Password + code")), ("saml".into(), t("Browser (SAML)"))]))
                    }
                }
                {move || if draft.saml() {
                    view! { Field(label = t("Callback port")) { TextBox(value = draft.saml_port, label = t("Callback port"), disabled = fixed_now, on_enter = submit) } }.into_any()
                } else if draft.asks_password() {
                    view! { Field(label = t("Username"), class = "span-2") { TextBox(value = draft.username, label = t("Username"), disabled = fixed_now, on_enter = submit) } }.into_any()
                } else if draft.ovpn.with(Option::is_some) {
                    muted(t("Client certificate"))
                } else {
                    ().into_any()
                }}
            }
            {move || match (openvpn.get(), draft.native()) {
                (true, true) => Some("Install OpenVPN Community 2.7 with DCO and tapctl in Program Files. Windows asks for approval on each connection."),
                (true, false) => Some("Requires OpenVPN 2.6 or later in the default WSL 2 distribution."),
                (false, true) if installed().native => Some("Native Windows: a Wintun adapter, no WSL. Ranges that overlap other routes and learn mode need WSL 2."),
                (false, true) => Some("The Native Windows backend is not installed. Run the installer again and choose it."),
                (false, false) => None,
            }.map(|words| muted(t(words)))}
            row(class = "h2 section") {{icon(SLIDERS_HORIZONTAL, 17)} text {{t("Options")}}}
            Tick(checked = auto_detect, disabled = fixed_now, on_change = set_auto_detect) {{t("Use gateway routes and DNS")}}
            if move || !openvpn.get() || !draft.native() {
                Tick(checked = keep_alive, disabled = busy, on_change = set_keep_alive) {{t("Keep alive (traffic every 5 minutes)")}}
            }
            Tick(checked = auto_reconnect, disabled = busy, on_change = set_auto_reconnect) {
                column {
                    text {{t("Reconnect after an unexpected drop")}}
                    text(class = "hint") {{t("If it needs a code, a browser sign-in or Windows approval, it is tried once and then paused.")}}
                }
            }
            if move || draft.asks_password() {
                Tick(checked = remember, disabled = busy, on_change = set_remember) {
                    column {
                        text {{t("Remember password in Windows Credential Manager")}}
                        text(class = "hint") {{t("Saved after the next successful sign-in on this PC. Codes are always asked.")}}
                    }
                }
            }
            box(class = "form-grid") {
                Field(label = t("Always route")) { TextBox(value = draft.networks, label = t("Always route"), placeholder = "10.0.10.0/24", disabled = busy, on_enter = submit) }
                Field(label = t("Never route")) { TextBox(value = draft.excluded, label = t("Never route"), placeholder = "10.0.99.0/24", disabled = busy, on_enter = submit) }
            }
            row(class = "row end-row form-end") {
                {on_cancel.map(|cancel| view! { Btn(class = "ghost", on:click = move |_| cancel.run(())) {{t("Cancel")}} }.into_any())}
                Btn(class = "action small", disabled = sig(move || !ready.get()), on:click = move |_| save()) {{t("Save")}}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_needs_a_name_a_gateway_and_valid_ports() {
        let owner = Owner::new();
        owner.with(|| {
            let draft = Draft::new(new_form(Backend::Wsl));
            assert_eq!(draft.form(), None);
            draft.name.set(" Work ".into());
            draft.host.set("vpn.example".into());
            draft.networks.set("10.0.1.0/24, 10.0.2.0/24".into());
            let form = draft.form().unwrap();
            assert_eq!((form.name.as_str(), form.port, form.networks.len()), ("Work", 443, 2));
            for port in ["0", "70000", "x", ""] {
                draft.port.set(port.into());
                assert_eq!(draft.form(), None, "{port}");
            }
            draft.port.set("8443".into());
            draft.saml_port.set(String::new());
            assert!(draft.form().is_some());
            draft.authentication.set("saml".into());
            assert_eq!(draft.form(), None);
        });
    }

    #[test]
    fn another_type_starts_over_and_openvpn_needs_a_file() {
        Owner::new().with(|| {
            let draft = Draft::new(ConnectionForm { name: "Work".into(), host: "vpn.example".into(), remember_password: true, ..new_form(Backend::Wsl) });
            draft.kind.set("openvpn".into());
            draft.reset_gateway();
            assert!(!draft.remember_password.get_untracked() && !draft.asks_password());
            draft.host.set("vpn.example".into());
            assert_eq!(draft.form(), None);
        });
    }
}
