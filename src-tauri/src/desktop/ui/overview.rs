//! The first page: combined traffic and how Windows reaches each VPN.

use super::{
    super::*,
    i18n::{count, t, tf},
    icons::*,
    state::{Page, Store, Tab},
    traffic::*,
    widgets::*,
};
use zgui::{prelude::*, reactive::UnsyncCallback, vocab::Role};

#[component]
pub fn OverviewPage() -> impl IntoView {
    let store = expect_context::<Store>();
    let ranges = move || store.snapshot.with(|snapshot| snapshot.as_ref().map_or(0, |snapshot| snapshot.mappings.len()));
    let online = Memo::new(move |_| store.profiles.with(|profiles| profiles.iter()
        .filter(|profile| profile.managed.state == "connected").map(|profile| (profile.id, profile.name.clone())).collect::<Vec<_>>()));
    let any_online = Memo::new(move |_| !online.with(Vec::is_empty));
    view! {
        row(class = "page-head") {
            column(class = "page-title") {
                box(class = "h1") {{t("Overview")}}
                text(class = "quiet") {{move || format!("{} · {}",
                    tf("{online} of {total} online", &[("online", &online.with(Vec::len)), ("total", &store.profiles.with(|profiles| profiles.len()))]),
                    count(ranges(), "{n} range", "{n} ranges"))}}
            }
            Btn(class = "action", on:click = move |_| store.page.set(Some(Page::New))) {{icon(PLUS, 16)} text {{t("Add a VPN")}}}
        }
        column(class = "stack") {
            if move || any_online.get() { Bandwidth(online = online) }
            Topology()
        }
    }
}

#[component]
fn Bandwidth(online: Memo<Vec<(Profile, String)>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let seconds = RwSignal::new_local("60".to_owned());
    let span = sig(move || seconds.with(|seconds| seconds.parse::<usize>().unwrap_or(60)));
    let scope = RwSignal::new_local(String::new());
    let source = Memo::new(move |_| {
        let scope = scope.get();
        online.with(|online| online.iter().map(|(id, _)| *id).find(|id| id.to_string() == scope))
    });
    // The flows in view, once every one of them has reported.
    let shown = Memo::new(move |_| {
        let wanted = source.get().map_or_else(|| online.with(|online| online.iter().map(|(id, _)| *id).collect()), |id| vec![id]);
        store.traffic.with(|traffic| wanted.iter().map(|id| traffic.iter().find(|flow| flow.profile == *id).cloned()).collect::<Option<Vec<_>>>())
    });
    let sum = move |of: fn(&TrafficView) -> Option<f64>| shown.with(|shown| shown.as_ref()
        .and_then(|flows| flows.iter().map(of).try_fold(0.0, |total, value| Some(total + value?))));
    let tone = sig(move || source.get().map_or("combined", tone).to_owned());
    let options = sig(move || std::iter::once((String::new(), t("Combined traffic")))
        .chain(online.get().into_iter().map(|(id, name)| (id.to_string(), name))).collect());
    view! {
        column(class = "panel bandwidth") {
            row(class = "traffic-head") {
                box(class = "h2") {{t("Traffic")}}
                row(class = "row") {
                    Pick(value = scope, options = options, label = t("Traffic source"))
                    Choice(value = sig(move || seconds.get()), label = t("Traffic history"), on_pick = UnsyncCallback::new(move |next| seconds.set(next)),
                        options = vec![("60".into(), "1 min".into()), ("300".into(), "5 min".into())])
                }
            }
            row(class = "totals") {
                column(class = "total") {
                    row(class = "total-name") { {move || tinted(&tone.get(), ARROW_DOWN_LEFT)} text {{t("Download")}} }
                    text(class = "total-value") {{move || rate(sum(|flow| flow.down))}}
                }
                column(class = "total") {
                    row(class = "total-name") { {move || tinted(upload_class(&tone.get()), ARROW_UP_RIGHT)} text {{t("Upload")}} }
                    text(class = "total-value") {{move || rate(sum(|flow| flow.up))}}
                }
                column(class = "total") {
                    row(class = "total-name") {{icon(ARROW_RIGHT_LEFT, 15)} text {{t("Transferred")}}}
                    text(class = "total-value") {{move || sum(|flow| Some((flow.total_down + flow.total_up) as f64)).map_or_else(|| "–".to_owned(), bytes)}}
                }
            }
            TrafficChart(history = sig(move || shown.with(|shown| shown.as_ref().map(|flows| aggregate(flows, span.get())).unwrap_or_default())),
                seconds = span, tone = tone, legend = false)
            if move || shown.with(|shown| shown.iter().flatten().any(|flow| !flow.healthy)) {
                text(class = "warn") {{t("No samples for a few seconds. The tunnel may be stuck.")}}
            }
        }
    }
}

/// Windows, then the WSL 2 node for tunnels that run there, then one branch per connection.
#[component]
fn Topology() -> impl IntoView {
    let store = expect_context::<Store>();
    let filter = RwSignal::new_local(String::new());
    let many = Memo::new(move |_| store.profiles.with(|profiles| profiles.len() > 4));
    let visible = Memo::new(move |_| {
        let needle = filter.get().trim().to_lowercase();
        store.profiles.with(|profiles| profiles.iter()
            .filter(|profile| [&profile.name, &profile.gateway].iter().any(|value| value.to_lowercase().contains(&needle)))
            .cloned().collect::<Vec<_>>())
    });
    let tree = move || {
        let rows = visible.get();
        if rows.is_empty() {
            return muted(t("No matching VPNs."));
        }
        let (native, wsl): (Vec<_>, Vec<_>) = rows.into_iter()
            .partition(|profile| profile.connection.as_ref().is_some_and(|form| form.backend == Backend::Native));
        let both = !native.is_empty() && !wsl.is_empty();
        let mut paths = Vec::new();
        for (rows, in_wsl) in [(native, false), (wsl, true)] {
            if rows.is_empty() {
                continue;
            }
            let alone = rows.len() == 1;
            let last = rows.len() - 1;
            let branches = rows.into_iter().enumerate()
                .map(|(index, profile)| branch(store, profile, joint(alone, index == 0, index == last))).collect::<Vec<_>>();
            let side = if both { joint(false, !in_wsl, in_wsl) } else { "joint only" };
            paths.push(view! {
                row(class = "path", a11y:role = Role::Group, a11y:label = if in_wsl { t("WSL 2") } else { t("Native Windows") }) {
                    box(class = side) {} box(class = "arm") {}
                    {if in_wsl {
                        view! {
                            column(class = "computer") {{icon(SQUARE_TERMINAL, 23)} text {{t("WSL 2")}}}
                            box(class = "arm")
                        }.into_any()
                    } else if both {
                        // Lines the native branches up with the ones behind the WSL node.
                        view! { box(class = "bypass") }.into_any()
                    } else {
                        ().into_any()
                    }}
                    column(class = "tunnels") {{branches}}
                }
            }.into_any());
        }
        view! {
            row(class = "branches") {
                column(class = "computer") {{icon(MONITOR, 24)} text {"Windows"}}
                box(class = "arm")
                column(class = "paths") {{paths}}
            }
        }.into_any()
    };
    view! {
        column(class = "panel topology") {
            row(class = "traffic-head") {
                box(class = "h2") {{t("Network topology")}}
                if move || many.get() { TextBox(value = filter, label = t("Filter VPNs"), placeholder = t("Filter VPNs"), class = "search") }
            }
            {tree}
        }
    }
}

fn tinted(class: &str, outline: &'static str) -> AnyView {
    let class = class.to_owned();
    view! { box(class = class) {{icon(outline, 16)}} }.into_any()
}

/// The piece of the vertical line beside one child of a fork.
fn joint(alone: bool, first: bool, last: bool) -> &'static str {
    match (alone, first, last) {
        (true, ..) => "joint only",
        (_, true, _) => "joint first",
        (_, _, true) => "joint last",
        _ => "joint",
    }
}

fn branch(store: Store, profile: ProfileView, joint: &'static str) -> AnyView {
    let id = profile.id;
    let connected = profile.managed.state == "connected";
    let ranges = store.snapshot.with(|snapshot| snapshot.iter().flat_map(|snapshot| &snapshot.mappings).filter(|row| row.mapping.profile == id).count());
    let flow = Memo::new(move |_| store.traffic_of(id));
    let speed = Memo::new(move |_| flow.with(|flow| match flow.as_ref().map_or(0.0, |flow| flow.down.unwrap_or(0.0) + flow.up.unwrap_or(0.0)) {
        speed if speed > 1_000_000.0 => 2,
        speed if speed > 0.0 => 1,
        _ => 0,
    }));
    let label = format!("{} · {}", profile.name, profile.gateway);
    let routes_label = format!("{} · {}", t("Routes"), profile.name);
    let status = status_text(&profile);
    view! {
        row(class = format!("branch-line {}", tone(id))) {
            box(class = joint) {}
            box(class = "arm", class:stream = move || speed.get() > 0, class:fast = move || speed.get() > 1) {}
            row(class = "branch") {
                Btn(class = "branch-session", label = label, on:click = move |_| store.open(id, Tab::Session)) {
                    box(class = "tunnel-icon") {{icon(if connected { SHIELD_CHECK } else { SHIELD }, 18)}}
                    column(class = "branch-name") {
                        text(class = "branch-title") {{profile.name}}
                        text(class = "branch-state") {{status}}
                    }
                    if move || flow.with(Option::is_some) {
                        column(class = "flow-speed") {
                            text {{move || format!("↓ {}", rate(flow.with(|flow| flow.as_ref().and_then(|flow| flow.down))))}}
                            text {{move || format!("↑ {}", rate(flow.with(|flow| flow.as_ref().and_then(|flow| flow.up))))}}
                        }
                    }
                }
                Btn(class = "branch-routes", label = routes_label, on:click = move |_| store.open(id, Tab::Routes)) {
                    text {{count(ranges, "{n} range", "{n} ranges")}} {icon(CHEVRON_RIGHT, 14)}
                }
            }
        }
    }.into_any()
}
