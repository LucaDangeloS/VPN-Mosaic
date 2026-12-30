//! One connection: its session, routes, DNS, settings and log.

use super::{
    super::*,
    address_map::*,
    connection_form::*,
    i18n::{count, t, tf, tr},
    state::{active, state_name, Confirm, Store, Tab},
    traffic::*,
    widgets::*,
};
use zgui::{
    prelude::*,
    reactive::{spawn_detached, LocalStorage, UnsyncCallback},
    vocab::Role,
};

const TUNNEL_MODES: [(&str, &str, &str); 4] = [
    ("off", "Off", "Nothing. The VPN stays connected"),
    ("split", "Split", "Its ranges and domains only"),
    ("full", "Full", "All traffic and DNS"),
    ("learn", "Learn", "Full, and records what you use"),
];

/// What the page needs to know about its connection. Values that did not change wake nothing.
#[derive(Clone, Copy)]
struct Current {
    store: Store,
    id: Profile,
    view: Memo<Option<ProfileView>>,
    mappings: Memo<Vec<MappingView>>,
}

impl Current {
    fn state(self) -> String {
        self.read(|view| view.managed.state.clone())
    }

    /// Tracked; the default once the connection is gone.
    fn read<T: Default>(self, of: impl FnOnce(&ProfileView) -> T) -> T {
        self.view.with(|view| view.as_ref().map(of).unwrap_or_default())
    }

    fn live(self) -> bool {
        self.read(|view| active(&view.managed.state))
    }

    fn native(self) -> bool {
        self.read(|view| view.connection.as_ref().is_some_and(|form| form.backend == Backend::Native))
    }

    /// The gateway pushed its own ranges and no default route: everything else would be dropped.
    fn split_only(self) -> bool {
        self.read(|view| view.connection.as_ref().is_some_and(|form| form.auto_detect)
            && view.detected.as_ref().is_some_and(|detected| !detected.full_tunnel && !detected.networks.is_empty()))
    }

    fn can_connect(self) -> bool {
        let store = self.store;
        let inventory = store.snapshot.with(|snapshot| snapshot.as_ref().is_some_and(|snapshot| snapshot.inventory_error.is_none()));
        let other_starting = store.profiles.with(|profiles| profiles.iter().any(|profile| profile.id != self.id && profile.managed.state == "starting"));
        inventory && !other_starting && !store.task.is_busy() && self.review().is_none()
            && self.view.with(|view| view.as_ref().is_some_and(|view| view.connection.is_some() && view.blocked.is_none() && view.dns.blocked.is_none()))
            && self.mappings.with(|rows| rows.iter().all(|row| row.mapping.blocked.is_none()))
    }

    fn review(self) -> Option<Review> {
        self.store.review.with(|review| review.as_ref().filter(|(profile, _)| *profile == self.id).map(|(_, review)| review.clone()))
    }

    /// Connects with the plan on screen.
    fn connect(self, approval: Option<String>) {
        self.store.connect(self.id, Some(self.store.planned(self.id)), approval);
    }
}

#[component]
pub fn ProfilePage(id: Profile) -> impl IntoView {
    let store = expect_context::<Store>();
    let current = Current {
        store,
        id,
        view: Memo::new(move |_| store.profiles.with(|profiles| profiles.iter().find(|profile| profile.id == id).cloned())),
        mappings: Memo::new(move |_| store.snapshot.with(|snapshot| snapshot.iter().flat_map(|snapshot| &snapshot.mappings)
            .filter(|row| row.mapping.profile == id).cloned().collect())),
    };
    let tab = Memo::new(move |_| store.tab.get());
    let live = Memo::new(move |_| current.live());
    let ranges = Memo::new(move |_| current.mappings.with(Vec::len));
    let light = Memo::new(move |_| current.read(|view| shown_state(view).to_owned()));
    let asking = Memo::new(move |_| current.read(|view| view.managed.prompt.is_some()));

    let load = move || if matches!(tab.get_untracked(), Tab::Session | Tab::Routes | Tab::Dns) { store.load_learned(id) };
    effect(move |_: Option<()>| { tab.track(); load(); });
    every(Duration::from_secs(5), move || if matches!(tab.get_untracked(), Tab::Routes | Tab::Dns) && current.view.with_untracked(|view|
        view.as_ref().is_some_and(|view| view.managed.state == "connected")) { load() });

    let status = move || current.read(|view| {
        let session = &view.managed;
        if let Some(label) = view.external_label.filter(|_| shown_state(view) != session.state) {
            return t(label);
        }
        let name = t(state_name(&session.state));
        match session.mode.as_deref().filter(|_| session.state == "connected") {
            Some("off") => format!("{name} · {}", t("traffic off")),
            Some(mode) => {
                let mode = TUNNEL_MODES.iter().find(|(known, ..)| *known == mode).map_or("", |(_, name, _)| name);
                format!("{name} · {}", tf("{mode} tunnel", &[("mode", &t(mode))]))
            }
            None => name,
        }
    });
    let tabs = [(Tab::Session, "Session"), (Tab::Routes, "Routes"), (Tab::Dns, "DNS"), (Tab::Settings, "Settings"), (Tab::Log, "Log")].map(|(entry, name)| view! {
        control(class = "tab", class:on = move || tab.get() == entry, tabindex = Focus::Sequential, a11y:role = Role::Tab,
            a11y:selected = move || tab.get() == entry, on:click = move |_| store.tab.set(entry)) {
            text {{t(name)}}
            {move || match entry {
                Tab::Session if asking.get() => Some(view! { text(class = "badge hot") {"!"} }.into_any()),
                Tab::Routes => Some(view! { text(class = "badge") {{ranges.get().to_string()}} }.into_any()),
                _ => None,
            }}
        }
    }.into_any()).into_iter().collect::<Vec<_>>();
    view! {
        row(class = "page-head") {
            column(class = "page-title") {
                row(class = "eyebrow") {
                    {move || { let class = format!("led {}", light.get()); view! { box(class = class) }.into_any() }}
                    text {{status}}
                }
                box(class = "h1") {{move || current.read(|view| view.name.clone())}}
                text(class = "code quiet") {{move || current.read(|view| view.gateway.clone())}}
            }
            if move || live.get() {
                Btn(class = "action off", disabled = sig(move || store.task.is_busy() || current.state() == "stopping"), on:click = move |_| store.disconnect(id)) {{t("Disconnect")}}
            } else {
                Btn(class = "action", disabled = sig(move || !current.can_connect()), on:click = move |_| current.connect(None)) {
                    {move || t(if store.task.busy.with(|busy| busy.as_deref() == Some(id.to_string().as_str())) { "Checking…" } else { "Connect" })}
                }
            }
        }
        row(class = "tabs", a11y:role = Role::TabList) {{tabs}}
        {move || match tab.get() {
            Tab::Session => view! { SessionTab(current = current) }.into_any(),
            Tab::Routes => view! { RoutesTab(profile = id) }.into_any(),
            Tab::Dns => view! { DnsTab(current = current) }.into_any(),
            Tab::Settings => view! { SettingsTab(current = current) }.into_any(),
            Tab::Log => view! { LogTab(current = current) }.into_any(),
        }}
    }
}

#[component]
fn SessionTab(current: Current) -> impl IntoView {
    let Current { store, id, view, .. } = current;
    let prompt = Memo::new(move |_| current.read(|view| view.managed.prompt.clone()));
    let review = Memo::new(move |_| current.review());
    let connected = Memo::new(move |_| current.state() == "connected");
    let has_mode = Memo::new(move |_| connected.get() && current.read(|view| view.managed.mode.is_some()));
    let portal = Memo::new(move |_| !current.live() && current.read(|view| view.connection.as_ref().is_some_and(|form| form.kind != VpnKind::OpenVpn)));
    let messages = move || view.get().map(|view| {
        let session = &view.managed;
        let running = active(&session.state);
        let mut shown = Vec::new();
        if !session.detail.is_empty() && (running || session.state == "failed") {
            let words = tr(&session.detail);
            shown.push(if session.state == "failed" { alert(words) } else { view! { text(class = "status-line") {{words}} }.into_any() });
        }
        if let Some(next) = &session.reconnect {
            let words = match next.seconds {
                None => tf("Reconnecting, attempt {n} of {limit}.", &[("n", &next.attempt), ("limit", &next.limit)]),
                Some(seconds) => tf("The connection dropped. Attempt {n} of {limit} in {seconds} s.",
                    &[("n", &next.attempt), ("limit", &next.limit), ("seconds", &seconds)]),
            };
            shown.push(view! {
                row(class = "note spread", a11y:role = Role::Status) {
                    text {{words}}
                    Btn(class = "ghost", on:click = move |_| store.disconnect(id)) {{t("Stop reconnecting")}}
                }
            }.into_any());
        }
        shown.extend(session.notice.as_deref().map(|notice| note(tr(notice))));
        shown.extend(view.blocked.filter(|_| !running).map(|reason| note(tr(reason))));
        shown
    });
    let gateway_notes = move || {
        let ranges = current.mappings.with(Vec::is_empty);
        view.get().map(|view| {
            let mut shown = Vec::new();
            if !view.unrouted.is_empty() {
                shown.push(note(tf("Not routed by this VPN: {list}", &[("list", &view.unrouted.join(", "))])));
            }
            if let Some(detected) = &view.detected {
                if !detected.servers.is_empty() && detected.suffixes.is_empty() && view.manual_dns.suffixes.is_empty() {
                    shown.push(note(t("Gateway pushed no DNS domains.")));
                }
                if detected.full_tunnel && ranges && !current.native() {
                    shown.push(note(t("Full-tunnel gateway: no ranges pushed. Use Learn.")));
                }
            }
            shown
        })
    };
    let routes = move || current.mappings.with(|rows| {
        let translated = rows.iter().filter(|row| row.mapping.alias.is_some()).count();
        let direct = tf("{n} direct", &[("n", &(rows.len() - translated))]);
        match (rows.is_empty(), translated) {
            (true, _) => t("None"),
            (_, 0) => direct,
            _ => format!("{direct} · {}", tf("{n} translated", &[("n", &translated)])),
        }
    });
    let learned = move || match store.learned.with(|learned| learned.get(&id).map_or(0, |learned| learned.networks.len())) {
        0 => t("None"),
        n => count(n, "{n} range", "{n} ranges"),
    };
    let sign_in = move || current.read(|view| {
        let Some(form) = &view.connection else { return String::new() };
        if form.ovpn.as_ref().is_some_and(|source| !source.password) {
            return t("Client certificate");
        }
        if form.authentication == Authentication::Saml {
            return t("Browser (SAML)");
        }
        let mut parts = vec![t("Password")];
        parts.extend((!form.username.is_empty()).then(|| form.username.clone()));
        parts.extend(view.saved_password.then(|| t("saved")));
        parts.join(" · ")
    });
    view! {
        column(class = "stack") {
            {move || review.get().map(|review| certificate(current, &review))}
            {move || prompt.get().map(|prompt| view! { PromptForm(current = current, prompt = prompt) }.into_any())}
            {messages}
            if move || portal.get() {
                row(class = "row") {
                    Btn(class = "link", on:click = move |_| store.perform("portal", async move { store.run(move |controller| open_portal(controller, id)).await })) {{t("Change password")}}
                    {muted(format!("· {}", t("Expired passwords are renewed on the gateway's portal.")))}
                }
            }
            if move || has_mode.get() { ModePanel(current = current) }
            if move || connected.get() { TrafficPanel(profile = id) }
            {gateway_notes}
            column(class = "panel facts") {
                {fact("Routes", view! { text {{routes}} Btn(class = "link", on:click = move |_| store.tab.set(Tab::Routes)) {{t("View")}} }.into_any())}
                {fact("Learned", view! { text {{learned}} }.into_any())}
                {fact("Split DNS", view! { text {{move || current.read(|view| if view.dns.config.suffixes.is_empty() { t("Off") } else { view.dns.config.suffixes.join(", ") })}} }.into_any())}
                {fact("Runs on", view! { text {{move || t(if current.native() { "Native Windows" } else { "WSL 2" })}} }.into_any())}
                {fact("Sign-in", view! { text {{sign_in}} }.into_any())}
            }
        }
    }
}

/// Only the user can accept a certificate, after seeing both fingerprints.
fn certificate(current: Current, review: &Review) -> AnyView {
    let Review { certificate, previous_fingerprint } = review.clone();
    let title = t(if previous_fingerprint.is_some() { "The gateway certificate changed" } else { "Check the gateway certificate" });
    let approval = certificate.fingerprint.clone();
    let warnings = [(certificate.name_matches, "The certificate name differs from the gateway hostname."),
        (certificate.chain_trusted, "Windows could not verify the certificate issuer.")]
        .into_iter().filter(|(fine, _)| !fine).map(|(_, words)| view! { text(class = "warn") {{t(words)}} }.into_any()).collect::<Vec<_>>();
    view! {
        column(class = "panel") {
            box(class = "h2") {{title}}
            column(class = "facts") {
                {fact("Subject", said(certificate.subject))}
                {fact("Issuer", said(certificate.issuer))}
                {fact("Expires", said(certificate.expires))}
                {previous_fingerprint.map(|fingerprint| fact("Previous SHA-256", code(fingerprint)))}
                {fact("Presented SHA-256", code(certificate.fingerprint))}
            }
            {warnings}
            row(class = "row") {
                Btn(class = "ghost", on:click = move |_| current.store.review.set(None)) {{t("Cancel")}}
                Btn(class = "action small", disabled = sig(move || current.store.task.is_busy()), on:click = move |_| current.connect(Some(approval.clone()))) {{t("Trust and connect")}}
            }
        }
    }.into_any()
}

/// The question the gateway asks, in place of a terminal. The answer goes straight to it.
#[component]
fn PromptForm(current: Current, prompt: Prompt) -> impl IntoView {
    let Current { store, id, .. } = current;
    let answer = RwSignal::new_local(String::new());
    let field = NodeRef::new();
    focus_when_ready(field);
    let busy = sig(move || store.task.busy.with(|busy| busy.as_deref() == Some("answer")));
    let send = move || {
        if busy.get_untracked() {
            return;
        }
        let value = answer.get_untracked();
        answer.set(String::new());
        store.perform("answer", async move { store.run(move |controller| controller.answer(id, &value)).await });
    };
    view! {
        column(class = "panel prompt") {
            text(class = "prompt-text") {{prompt.text.clone()}}
            row(class = "row") {
                TextBox(value = answer, label = prompt.text, secret = prompt.secret, node_ref = field, class = "wide mono", on_enter = UnsyncCallback::new(move |()| send()))
                Btn(class = "action small", disabled = busy, on:click = move |_| send()) {{t("Send")}}
            }
        }
    }
}

#[component]
fn ModePanel(current: Current) -> impl IntoView {
    let Current { store, id, .. } = current;
    let mode = Memo::new(move |_| current.read(|view| view.managed.mode.clone().unwrap_or_default()));
    let split_only = Memo::new(move |_| current.split_only());
    let native = Memo::new(move |_| current.native());
    let choices = TUNNEL_MODES.map(|(entry, name, words)| {
        let unavailable = move || (split_only.get() && matches!(entry, "full" | "learn")) || (native.get() && entry == "learn");
        view! {
            Btn(class = "mode", disabled = sig(move || store.task.is_busy() || unavailable()), a11y:role = Role::RadioButton,
                a11y:toggled = move || toggled(mode.get() == entry), class:on = move || mode.get() == entry,
                on:click = move |_| if mode.with_untracked(|mode| mode != entry) {
                    store.perform(id.to_string(), async move {
                        store.run(move |controller| controller.set_mode(id, entry)).await?;
                        store.read_sessions().await
                    });
                }) {
                text(class = "mode-name") {{t(name)}}
                text(class = "mode-text") {{t(words)}}
            }
        }.into_any()
    }).into_iter().collect::<Vec<_>>();
    view! {
        column(class = "panel") {
            box(class = "h2") {{move || tf("What goes through {name}", &[("name", &current.read(|view| view.name.clone()))])}}
            box(class = "modes", a11y:role = Role::RadioGroup, a11y:label = t("Tunnel mode")) {{choices}}
            {move || if split_only.get() {
                Some(muted(t("No internet route: Full and Learn are unavailable.")))
            } else {
                native.get().then(|| muted(t("Learn mode needs the WSL 2 backend.")))
            }}
        }
    }
}

#[component]
fn DnsTab(current: Current) -> impl IntoView {
    let Current { store, id, view, .. } = current;
    let manual = view.with_untracked(|view| view.as_ref().map(|view| view.manual_dns.clone()).unwrap_or_default());
    let suffixes = RwSignal::new_local(manual.suffixes.join(", "));
    let servers = RwSignal::new_local(manual.servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "));
    let skipped: RwSignal<Vec<String>> = RwSignal::new(Vec::new());
    let live = Memo::new(move |_| current.live());
    let locked = sig(move || live.get() || store.task.is_busy());
    let seen = Memo::new(move |_| store.learned.with(|learned| learned.get(&id).map(|learned| learned.suffixes.clone()).unwrap_or_default()));
    let offered = Memo::new(move |_| seen.with(|seen| skipped.with(|skipped| seen.iter().map(|row| row.suffix.clone()).filter(|suffix| !skipped.contains(suffix)).collect::<Vec<_>>())));
    let list = |values: Vec<String>, none: &str| if values.is_empty() { t(none) } else { values.join(", ") };
    let addresses = |servers: &[Ipv4Addr]| servers.iter().map(ToString::to_string).collect::<Vec<_>>();
    let blocked = move || current.read(|view| view.dns.blocked.clone()).map(|reason| view! {
        row(class = "alert spread") {
            text {{tr(&reason)}}
            Btn(class = "link", disabled = locked, on:click = move |_| store.release_alias(id, "dns-resolver".into())) {{t("Pick a new relay address")}}
        }
    });
    let rows = move || seen.get().into_iter().map(|row| {
        let suffix = row.suffix.clone();
        let known = suffix.clone();
        view! {
            row(class = "list-row") {
                Tick(checked = sig(move || skipped.with(|skipped| !skipped.contains(&known))), on_change = UnsyncCallback::new(move |on: bool| skipped.update(|skipped| {
                    skipped.retain(|entry| *entry != suffix);
                    if !on { skipped.push(suffix.clone()) }
                }))) {{code(row.suffix.clone())}}
                {muted(row.names.iter().take(3).cloned().collect::<Vec<_>>().join(", "))}
            }
        }.into_any()
    }).collect::<Vec<_>>();
    let accept = move || {
        let chosen = offered.get_untracked();
        store.perform("suffixes", async move {
            store.run(move |controller| controller.accept_suffixes(id, chosen)).await?;
            store.load_learned(id);
            store.refresh().await
        });
    };
    let save = move || if !locked.get_untracked() {
        let (suffixes, servers) = (words(&suffixes.get_untracked()), words(&servers.get_untracked()));
        store.change("dns", move |controller| save_dns(controller, id, suffixes, servers));
    };
    let submit = UnsyncCallback::new(move |()| save());
    view! {
        column(class = "stack") {
            column(class = "facts") {
                {fact("Domains", view! { text {{move || list(current.read(|view| view.dns.config.suffixes.clone()), "None")}} }.into_any())}
                {fact("VPN servers", view! { text {{move || list(current.read(|view| addresses(&view.dns.config.servers)), "None")}} }.into_any())}
                {fact("Relay address", view! { text {{move || current.read(|view| view.dns.address.clone()).unwrap_or_else(|| t("Not needed"))}} }.into_any())}
                {move || current.read(|view| view.detected.clone()).map(|detected| fact("From gateway",
                    said(list(detected.suffixes.iter().cloned().chain(addresses(&detected.servers)).collect(), "Nothing yet"))))}
            }
            {blocked}
            if move || !seen.with(Vec::is_empty) {
                column(class = "panel") {
                    box(class = "h2") {{t("Seen on this VPN")}}
                    column(class = "list") {{rows}}
                    row(class = "row") {
                        Btn(class = "action small", disabled = sig(move || store.task.is_busy() || offered.with(Vec::is_empty)), on:click = move |_| accept()) {
                            {move || tf("Add {count}", &[("count", &count(offered.with(Vec::len), "{n} domain", "{n} domains"))])}
                        }
                    }
                }
            }
            column(class = "panel form") {
                box(class = "h2") {{t("Manual")}}
                Field(label = t("Domains")) { TextBox(value = suffixes, label = t("Domains"), placeholder = "corp.example", disabled = sig(move || live.get()), on_enter = submit) }
                Field(label = t("DNS servers")) { TextBox(value = servers, label = t("DNS servers"), placeholder = "192.0.2.53", disabled = sig(move || live.get()), on_enter = submit) }
                row(class = "row") { Btn(class = "action small", disabled = locked, on:click = move |_| save()) {{t("Save DNS")}} }
            }
        }
    }
}

#[component]
fn SettingsTab(current: Current) -> impl IntoView {
    let Current { store, id, view, .. } = current;
    let live = Memo::new(move |_| current.live());
    let connected = Memo::new(move |_| current.state() == "connected");
    let busy: Signal<bool, LocalStorage> = sig(move || store.task.is_busy() || (live.get() && !connected.get()));
    let locked = sig(move || live.get());
    let form = view.with_untracked(|view| view.as_ref().and_then(|view| view.connection.clone())).map(|form| view! {
        FormPanel(initial = form, busy = busy, locked = locked,
            on_save = UnsyncCallback::new(move |form: ConnectionForm| store.change("save", move |controller| save_connection(controller, Some(id), form))))
    }.into_any());
    let name = move || current.read(|view| view.name.clone());
    view! {
        column(class = "stack") {
            {move || live.get().then(|| note(t(if connected.get() {
                "Keep alive, reconnection, password saving and route overrides apply now. Disconnect to edit the rest."
            } else {
                "Disconnect to edit."
            })))}
            {form}
            if move || current.read(|view| view.saved_password) {
                row(class = "row") {
                    {muted(t("A password is saved in Windows Credential Manager for this account."))}
                    Btn(class = "link", disabled = sig(move || store.task.is_busy()), on:click = move |_|
                        store.change("forget", move |controller| controller.forget_password(id))) {{t("Forget saved password")}}
                }
            }
            row(class = "danger-zone") {
                box(class = "h3") {{t("Remove this connection")}}
                Btn(class = "ghost danger", disabled = sig(move || live.get() || store.task.is_busy()), on:click = move |_|
                    store.confirm.set(Some(Confirm::RemoveConnection(id, untrack(name))))) {{move || tf("Remove {name}", &[("name", &name())])}}
            }
        }
    }
}

#[component]
fn LogTab(current: Current) -> impl IntoView {
    let Current { store, id, view, .. } = current;
    let log = RwSignal::new(String::new());
    let end = NodeRef::new();
    let load = move || spawn_detached(async move {
        if let Ok(text) = store.run(move |controller| Ok(controller.session_log(id))).await {
            if log.try_with_untracked(|known| *known != text) == Some(true) {
                log.set(text);
            }
        }
    });
    load();
    every(Duration::from_secs(1), move || if view.with_untracked(|view| view.as_ref().is_some_and(|view| active(&view.managed.state))) { load() });
    // Follows the newest line, once the new text has a height.
    let timers = Timers::current();
    let waiting = zgui::reactive::StoredValue::new_local(None);
    effect(move |_: Option<()>| {
        log.track();
        waiting.set_value(timers.as_ref().map(|timers| timers.set_timeout(Duration::from_millis(40), move || end.scroll_to(ScrollTarget::IntoViewEnd, ScrollBehavior::Instant))));
    });
    view! {
        scroll(class = "log") {
            text(class = "log-text") {{move || log.with(|log| if log.is_empty() { t("No output yet.") } else { log.clone() })}}
            box(node_ref = end, class = "log-end")
        }
    }
}
