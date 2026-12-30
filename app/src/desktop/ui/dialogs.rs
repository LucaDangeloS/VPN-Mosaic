//! Questions, the About box, the Settings window and the DNS page.

use super::{
    super::*,
    i18n::{count, t, tf, tr, LANGUAGES},
    state::{Confirm, Store},
    widgets::*,
    Shell,
};
use zgui::{
    prelude::*,
    reactive::{spawn_detached, UnsyncCallback},
};
use zgui_ui::prelude::{AlertDialogContentProps, AlertDialogProps, DialogContentProps, DialogProps};

/// What must be answered before going on. Escape or Cancel leaves everything as it was.
#[component]
pub fn ConfirmDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let open = sig(move || store.confirm.with(Option::is_some));
    // Kept while the dialog fades out.
    let last: RwSignal<Option<Confirm>> = RwSignal::new(None);
    effect(move |_: Option<()>| if let Some(confirm) = store.confirm.get() { last.set(Some(confirm)) });
    let question = move || last.get().map(|confirm| match confirm {
        Confirm::Quit(n) => tf("Disconnect {n} and quit VPNMosaic?", &[("n", &count(n, "{n} VPN", "{n} VPNs"))]),
        Confirm::RemoveConnection(_, name) => tf("Remove {name} and everything saved for it?", &[("name", &name)]),
        Confirm::RemoveGroup(_, name) => tf("Delete the group {name}? Its connections stay.", &[("name", &name)]),
    });
    let accept = move || t(if last.with(|last| matches!(last, Some(Confirm::Quit(_)))) { "Quit" } else { "Remove" });
    view! {
        AlertDialog(open = Binding::controlled(open, move |open: bool| if !open { store.confirm.set(None) })) {
            AlertDialogContent(class = "dialog") {
                text(class = "dialog-text") {{question}}
                row(class = "row end-row") {
                    Btn(class = "ghost", on:click = move |_| store.confirm.set(None)) {{t("Cancel")}}
                    Btn(class = "action small", on:click = move |_| if let Some(confirm) = store.confirm.get_untracked() {
                        store.confirm.set(None);
                        store.answer(confirm);
                    }) {{accept}}
                }
            }
        }
    }
}

#[component]
pub fn AboutDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        Dialog(open = Binding::controlled(sig(move || store.about.get()), move |open| store.about.set(open))) {
            DialogContent(class = "dialog", dismiss_control = false) {
                box(class = "h2") {{PRODUCT}}
                column(class = "facts") {
                    {fact("Version", said(env!("CARGO_PKG_VERSION")))}
                    {fact("License", said("MIT"))}
                }
                row(class = "row end-row") { Btn(class = "action small", on:click = move |_| store.about.set(false)) {{t("Close")}} }
            }
        }
    }
}

/// The Settings window, owned by the main one. The theme applies at once; the rest on Save.
#[component]
pub fn SettingsWindow() -> impl IntoView {
    let store = expect_context::<Store>();
    let shell = expect_context::<Shell>();
    let draft = RwSignal::new(store.preferences.get_untracked());
    let language = RwSignal::new_local(draft.with_untracked(|draft| draft.language.clone()));
    let error = RwSignal::new(String::new());
    let theme = sig(move || store.preferences.with(|preferences| if preferences.theme.is_empty() { "system".to_owned() } else { preferences.theme.clone() }));
    let pick_theme = UnsyncCallback::new(move |next: String| {
        let next = if next == "system" { String::new() } else { next };
        store.preferences.update(|preferences| preferences.theme = next.clone());
        shell.apply_theme(&next);
        spawn_detached(async move {
            if let Err(reason) = store.run(move |controller| save_theme(controller, &next)).await {
                error.set(tr(&reason));
            }
        });
    });
    let save = move || {
        let preferences = Preferences { language: language.get_untracked(), ..draft.get_untracked() };
        spawn_detached(async move {
            let result = store.run(move |controller| {
                save_preferences(controller, preferences)?;
                super::super::preferences(controller)
            }).await;
            match result {
                Ok(saved) => {
                    store.preferences.set(saved);
                    shell.close_settings();
                    shell.apply_language(store);
                }
                Err(reason) => error.set(tr(&reason)),
            }
        });
    };
    let option = move |of: fn(&mut Preferences) -> &mut bool| (
        sig(move || *of(&mut draft.get())),
        UnsyncCallback::new(move |on: bool| draft.update(|draft| *of(draft) = on)),
    );
    let (learning, set_learning) = option(|draft| &mut draft.learning);
    let (recent, set_recent) = option(|draft| &mut draft.recent_destinations);
    let (start, set_start) = option(|draft| &mut draft.start_with_windows);
    let (minimized, set_minimized) = option(|draft| &mut draft.start_minimized);
    let languages = std::iter::once((String::new(), t("System"))).chain(LANGUAGES.map(|(id, name)| (id.to_owned(), name.to_owned()))).collect::<Vec<_>>();
    let helper = store.backends.with_untracked(|backends| backends.helper);
    view! {
        scroll(class = "window", on:key_down = move |ev| if ev.key == Key::Named(NamedKey::Escape) { shell.close_settings() }) {
            Field(label = t("Language")) { Pick(value = language, options = fixed(languages), label = t("Language")) }
            Field(label = t("Appearance")) {
                Choice(value = theme, label = t("Appearance"), on_pick = pick_theme,
                    options = vec![("system".into(), t("System")), ("light".into(), t("Light")), ("dark".into(), t("Dark"))])
            }
            Field(label = t("Tunnel on connect")) {
                Choice(value = sig(move || draft.with(|draft| draft.default_mode.clone())), label = t("Tunnel on connect"),
                    on_pick = UnsyncCallback::new(move |mode| draft.update(|draft| draft.default_mode = mode)),
                    options = vec![("split".into(), t("Split")), ("full".into(), t("Full")), ("learn".into(), t("Learn"))])
            }
            Tick(checked = learning, on_change = set_learning) {{t("Learn routes automatically")}}
            Tick(checked = recent, on_change = set_recent) {{t("Show recent destinations (in memory, five minutes)")}}
            Field(label = t("Windows")) {
                Tick(checked = start, on_change = set_start) {{t("Start with Windows")}}
                Tick(checked = minimized, on_change = set_minimized, disabled = sig(move || !start.get())) {{t("Start minimized in the notification area")}}
                text(class = "hint") {{t("Closing the window keeps VPNMosaic in the notification area. Quit from its menu.")}}
                text(class = "hint") {{t(if helper {
                    "Helper service: running. Connections start without a Windows approval prompt."
                } else {
                    "Helper service: not installed. Each connection asks Windows for approval; install VPNMosaic for all users to add it."
                })}}
            }
            {move || error.with(|error| (!error.is_empty()).then(|| alert(error.clone())))}
            row(class = "row end-row") {
                Btn(class = "ghost", on:click = move |_| shell.close_settings()) {{t("Cancel")}}
                Btn(class = "action small", on:click = move |_| save()) {{t("Save")}}
            }
        }
    }
}

/// App-wide DNS: the order VPNs are asked for names no VPN domain covers. Saved on every change.
#[component]
pub fn DnsPage() -> impl IntoView {
    let store = expect_context::<Store>();
    let levels: RwSignal<Option<Vec<DnsLevel>>> = RwSignal::new(None);
    spawn_detached(async move {
        if let Ok(found) = store.run(preferences).await {
            levels.set(Some(found.dns_order));
        }
    });
    let busy = sig(move || store.task.is_busy());
    let change = move |next: Vec<DnsLevel>| {
        let before = levels.get_untracked();
        levels.set(Some(next.clone()));
        store.perform("dns-order", async move {
            let result = store.run(move |controller| save_dns_order(controller, next)).await;
            if result.is_err() {
                levels.set(before);
            }
            result
        });
    };
    let rows = move || levels.get().map(|levels| {
        let last = levels.len().saturating_sub(1);
        levels.iter().enumerate().map(|(index, level)| {
            let (id, enabled) = (level.profile, level.enabled);
            let step = |name: &str, arrow: &'static str, other: Option<usize>| {
                let levels = levels.clone();
                view! {
                    Btn(class = "ghost tiny", label = t(name), disabled = sig(move || busy.get() || other.is_none()), on:click = move |_| if let Some(other) = other {
                        let mut next = levels.clone();
                        next.swap(index, other);
                        change(next);
                    }) {{arrow}}
                }.into_any()
            };
            let toggled = levels.clone();
            view! {
                row(class = "dns-level", class:off = !enabled) {
                    text(class = "dns-rank") {{(index + 2).to_string()}}
                    Tick(checked = fixed(enabled), disabled = busy, on_change = UnsyncCallback::new(move |on: bool| {
                        let mut next = toggled.clone();
                        next[index].enabled = on;
                        change(next);
                    })) {{move || store.name(id)}}
                    row(class = "row end") {
                        {step("Move up", "↑", index.checked_sub(1))}
                        {step("Move down", "↓", (index < last).then_some(index + 1))}
                    }
                }
            }.into_any()
        }).collect::<Vec<_>>()
    });
    view! {
        row(class = "page-head") {
            column(class = "page-title") { text(class = "eyebrow") {{t("Network")}} box(class = "h1") {{t("DNS")}} }
        }
        column(class = "stack") {
            column(class = "panel") {
                Field(label = t("DNS for other names")) {
                    column(class = "dns-order") {
                        row(class = "dns-level") { text(class = "dns-rank") {"1"} text {{t("System DNS")}} }
                        {rows}
                    }
                    {muted(t("Asked in order until one answers. Off while a VPN is in Full."))}
                }
            }
            {muted(t("Hosts file entries always come first."))}
        }
    }
}
