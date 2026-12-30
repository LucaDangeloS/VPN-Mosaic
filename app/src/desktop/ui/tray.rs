//! The notification area: its icon and menu, and the dashboard window a click opens.

use super::{
    super::*,
    destinations::*,
    i18n::{mode_text, t, tf},
    icons::{icon, ARROW_UP_RIGHT, CHEVRON_DOWN, WAYPOINTS},
    state::{active, state_name, Confirm, Store, Tab, Task},
    traffic::*,
    widgets::*,
    Shell,
};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};
use zgui::{prelude::*, reactive::spawn_detached};

pub const WIDTH: f32 = 408.0;
pub const HEIGHT: f32 = 560.0;

/// "2 online · 1 failed"
fn summary(counts: [usize; 4]) -> String {
    let names = ["{n} online", "{n} changing", "{n} need input", "{n} failed"];
    let parts = counts.iter().zip(names).filter(|(n, _)| **n > 0).map(|(n, name)| tf(name, &[("n", n)])).collect::<Vec<_>>();
    if parts.is_empty() { t("All offline") } else { parts.join(" · ") }
}

/// Adds the icon. Its events arrive outside the UI's own, so they are posted to it.
pub fn create(store: Store, shell: Shell) -> Option<TrayIcon> {
    // Resource 1 is the icon build.rs embeds.
    let tray = TrayIconBuilder::new().with_icon(tray_icon::Icon::from_resource(1, Some((32, 32))).ok()?).with_tooltip(PRODUCT)
        .with_menu_on_left_click(false).build().ok()?;
    let posting = ui();
    TrayIconEvent::set_event_handler(Some(move |event| if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, position, .. } = event {
        super::post(&posting, move || shell.toggle_dashboard(position.x as i32, position.y as i32));
    }));
    let posting = ui();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| super::post(&posting, move || chosen(store, shell, event.id.as_ref())))));
    Some(tray)
}

/// The menu and tooltip for the state now.
pub fn update(tray: &TrayIcon, view: &TrayView) {
    let TrayView { counts, items } = view;
    let menu = Menu::new();
    let add = |id: &str, name: &str, enabled: bool| { let _ = menu.append(&MenuItem::with_id(id, name, enabled, None)); };
    let line = || { let _ = menu.append(&PredefinedMenuItem::separator()); };
    add("open", &t("Open VPNMosaic"), true);
    line();
    for item in items {
        let id = item.profile;
        let (action, verb) = match item.action {
            TrayAction::Answer => ("answer", "Answer…"),
            TrayAction::StopReconnecting => ("disconnect", "Stop reconnecting"),
            TrayAction::Disconnect => ("disconnect", "Disconnect"),
            TrayAction::Connect => ("connect", "Connect"),
        };
        // An ampersand would underline the next letter.
        add(&format!("{action} {id}"), &format!("{} — {}", item.name.replace('&', "&&"), t(verb)), item.enabled);
    }
    if !items.is_empty() {
        line();
        add("disconnect-all", &t("Disconnect all"), items.iter().any(|item| item.action != TrayAction::Connect));
    }
    add("settings", &t("Settings"), true);
    line();
    add("quit", &t("Quit"), true);
    tray.set_menu(Some(Box::new(menu)));
    let _ = tray.set_tooltip(Some(format!("{PRODUCT}\n{}", summary(*counts))));
}

fn chosen(store: Store, shell: Shell, id: &str) {
    let (action, profile) = id.split_once(' ').unwrap_or((id, ""));
    match (action, profile.parse::<Profile>()) {
        ("open", _) => shell.show_main(),
        ("settings", _) => shell.open_settings(),
        ("disconnect-all", _) => disconnect_everything(store),
        ("quit", _) => {
            let running = store.controller().active_profiles().len();
            if running == 0 {
                return store.answer(Confirm::Quit(0));
            }
            shell.show_main();
            store.confirm.set(Some(Confirm::Quit(running)));
        }
        ("answer", Ok(id)) => { shell.show_main(); store.open(id, Tab::Session); }
        ("connect", Ok(id)) => connect_from_tray(store, shell, id),
        ("disconnect", Ok(id)) => store.disconnect(id),
        _ => (),
    }
}

/// Shows the window: signing in, or accepting a certificate, happens there.
fn connect_from_tray(store: Store, shell: Shell, id: Profile) {
    shell.show_main();
    store.open(id, Tab::Session);
    if store.task.busy.with_untracked(Option::is_none) {
        store.connect(id, None, None);
    }
}

fn disconnect_everything(store: Store) {
    store.queue.set(None);
    store.perform("disconnect-all", async move {
        store.run(|controller| { controller.disconnect_all(); Ok(()) }).await?;
        store.read_sessions().await
    });
}

#[component]
pub fn Dashboard() -> impl IntoView {
    let store = expect_context::<Store>();
    let shell = expect_context::<Shell>();
    let task = Task::new();
    let inspector = Inspector::new(store, task);
    let selected: RwSignal<Option<Recent>> = RwSignal::new(None);
    let recent: RwSignal<Vec<Recent>> = RwSignal::new(Vec::new());
    let focused = use_window().focused();
    let online = Memo::new(move |_| store.sessions.with(|sessions| sessions.iter().any(|session| session.state == "connected")));
    let wanted = Memo::new(move |_| online.get() && store.preferences.with(|preferences| preferences.recent_destinations));
    let reset = move || {
        selected.set(None);
        task.error.set(String::new());
        inspector.clear();
    };
    let load = move || if focused.get_untracked() && wanted.get_untracked() {
        spawn_detached(async move {
            if let Ok(mut rows) = store.run(|controller| Ok(controller.recent_destinations())).await {
                rows.truncate(5);
                if recent.with_untracked(|known| *known != rows) {
                    recent.set(rows);
                }
            }
        });
    };
    effect(move |_: Option<()>| if focused.get() && wanted.get() { load() } else { reset(); recent.set(Vec::new()) });
    every(Duration::from_secs(1), load);
    let counts = Memo::new(move |_| store.sessions.with(|sessions| {
        let of = |wanted: &dyn Fn(&Session) -> bool| sessions.iter().filter(|session| wanted(session)).count();
        [of(&|session| session.state == "connected"), of(&|session| matches!(session.state.as_str(), "starting" | "stopping")),
            of(&|session| session.prompt.is_some()), of(&|session| session.state == "failed")]
    }));
    let error = move || {
        let error = task.error.get();
        let error = if error.is_empty() { store.task.error.get() } else { error };
        (!error.is_empty()).then(|| alert(error))
    };
    let rows = move || {
        let profiles = store.profiles.get();
        if profiles.is_empty() {
            return vec![muted(t("No connections yet."))];
        }
        profiles.iter().map(|profile| tray_row(store, shell, profile)).collect()
    };
    let destinations = move || {
        let rows = recent.get();
        if rows.is_empty() {
            return vec![muted(t("Nothing yet."))];
        }
        rows.into_iter().map(|row| {
            let path = row.via.map_or_else(|| t("Direct"), |id| store.name(id));
            let chosen = row.clone();
            view! {
                row(class = "destination-row") {
                    column(class = "destination") {
                        text(class = "strong clip") {{row.name.clone().unwrap_or_else(|| row.address.clone())}}
                        text(class = "hint clip") {{format!("{} · {path}", row.application)}}
                    }
                    Btn(class = "ghost tiny", disabled = sig(move || task.is_busy()), on:click = move |_| {
                        inspector.clear();
                        selected.set(Some(chosen.clone()));
                        inspector.inspect(chosen.address.clone());
                    }) { text {{t("Route via")}} {icon(CHEVRON_DOWN, 13)} }
                }
            }.into_any()
        }).collect()
    };
    let hide = move || shell.hide_dashboard();
    view! {
        column(class = "tray", on:key_down = move |ev| if ev.key == Key::Named(NamedKey::Escape) { hide() }) {
            row(class = "tray-head") {
                {super::brand(20)}
                text(class = "tray-summary", class:hot = move || counts.get()[2] > 0, class:bad = move || counts.get()[2] == 0 && counts.get()[3] > 0) {
                    {move || summary(counts.get())}
                }
            }
            {move || match selected.get() {
                Some(row) => view! {
                    scroll(class = "tray-inspector") {
                        row(class = "traffic-head") {
                            box(class = "h2") {{row.name.unwrap_or_else(|| t("Route via"))}}
                            Btn(class = "link", on:click = move |_| reset()) {{t("Close")}}
                        }
                        {error}
                        box { InspectionView(inspector = inspector, full = false) }
                        {move || (inspector.result.with(Option::is_none) && task.error.with(String::is_empty)).then(|| muted(t("Checking…")))}
                    }
                }.into_any(),
                None => view! {
                    scroll(class = "tray-body") {
                        {error}
                        column(class = "tray-list") {{rows}}
                        if move || wanted.get() {
                            row(class = "tray-section") { box(class = "h3") {{t("Recent destinations")}} text(class = "hint") {"5 min"} }
                            column(class = "tray-list") {{destinations}}
                        }
                    }
                }.into_any(),
            }}
            row(class = "tray-foot") {
                Btn(class = "link", on:click = move |_| { hide(); shell.show_main(); }) { text {{t("Open VPNMosaic")}} {icon(ARROW_UP_RIGHT, 14)} }
                Btn(class = "link danger", disabled = sig(move || !store.sessions.with(|sessions| sessions.iter()
                    .any(|session| active(&session.state) || session.reconnect.is_some()))), on:click = move |_| disconnect_everything(store)) {{t("Disconnect all")}}
            }
        }
    }
}

fn tray_row(store: Store, shell: Shell, profile: &ProfileView) -> AnyView {
    let (id, name, light) = (profile.id, profile.name.clone(), led(profile));
    let session = &profile.managed;
    let connected = session.state == "connected";
    let flow = Memo::new(move |_| store.traffic_of(id).filter(|_| connected));
    let flowing = Memo::new(move |_| flow.with(Option::is_some));
    let mode = session.mode.as_deref().filter(|_| connected).map(mode_text);
    let status = if session.prompt.is_some() { t("Needs input") } else if session.reconnect.is_some() { t("Reconnecting") } else { t(state_name(&session.state)) };
    let state = move || {
        let mut parts = vec![if flow.with(|flow| flow.as_ref().is_some_and(|flow| !flow.healthy)) { t("Not responding") } else { status.clone() }];
        parts.extend(mode.clone());
        parts.extend(flow.with(|flow| flow.as_ref().and_then(|flow| flow.connected_since)).map(|since| duration((unix_millis() / 1000).saturating_sub(since))));
        parts.join(" · ")
    };
    let open = move || { shell.hide_dashboard(); shell.show_main(); store.open(id, Tab::Session); };
    let action = if session.prompt.is_some() {
        view! { Btn(class = "action tiny", on:click = move |_| open()) {{t("Answer")}} }.into_any()
    } else if session.reconnect.is_some() || active(&session.state) {
        let verb = t(if session.reconnect.is_some() { "Cancel" } else { "Disconnect" });
        view! { Btn(class = "ghost tiny", disabled = fixed(session.state == "stopping"), on:click = move |_| store.disconnect(id)) {{verb}} }.into_any()
    } else {
        let verb = t(if session.state == "failed" { "Retry" } else { "Connect" });
        view! { Btn(class = "ghost tiny", on:click = move |_| { shell.hide_dashboard(); connect_from_tray(store, shell, id); }) {{verb}} }.into_any()
    };
    view! {
        row(class = "tray-row") {
            box(class = "tray-led") {{light}}
            column(class = "tray-main") {
                Btn(class = "tray-name", on:click = move |_| open()) {{chip(id)} text(class = "clip") {{name}}}
                text(class = "hint") {{state}}
                if move || flowing.get() {
                    Sparkline(history = sig(move || flow.with(|flow| flow.as_ref().map(|flow| flow.history.clone()).unwrap_or_default())),
                        seconds = fixed(60), tone = fixed(tone(id).to_owned()), height = 26u16)
                    row(class = "tray-rates") {
                        text {{move || format!("↓ {}", rate(flow.with(|flow| flow.as_ref().and_then(|flow| flow.down))))}}
                        text {{move || format!("↑ {}", rate(flow.with(|flow| flow.as_ref().and_then(|flow| flow.up))))}}
                    }
                }
            }
            {action}
        }
    }.into_any()
}

/// The logo of the window's heading.
pub fn mark(size: u8) -> AnyView {
    view! { box(class = "brand-mark") {{icon(WAYPOINTS, size)}} }.into_any()
}

#[cfg(test)]
mod tests {
    use super::{super::i18n::with_language, summary};

    #[test]
    fn the_summary_names_only_what_there_is() {
        with_language("en", || {
            assert_eq!(summary([0; 4]), "All offline");
            assert_eq!(summary([2, 0, 0, 1]), "2 online · 1 failed");
        });
    }
}
