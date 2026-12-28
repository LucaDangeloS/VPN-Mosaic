//! Groups: connections started together, one after another.

use super::{
    super::*,
    i18n::{count, t},
    icons::*,
    state::{active, Confirm, Queue, Store, Tab},
    widgets::*,
};
use zgui::{prelude::*, reactive::UnsyncCallback};

fn live(profile: &ProfileView) -> bool {
    profile.external || active(&profile.managed.state)
}

#[component]
pub fn GroupsPage() -> impl IntoView {
    let store = expect_context::<Store>();
    // Index of the group being edited; the number of groups for a new one.
    let editing: RwSignal<Option<usize>> = RwSignal::new(None);
    let groups = Memo::new(move |_| store.snapshot.with(|snapshot| snapshot.as_ref().map(|snapshot| snapshot.groups.clone()).unwrap_or_default()));
    let locked = Memo::new(move |_| store.task.is_busy() || editing.with(Option::is_some));
    let list = move || {
        let groups = groups.get();
        let edited = editing.get();
        let mut cards: Vec<AnyView> = Vec::new();
        for (index, group) in groups.iter().enumerate() {
            cards.push(if edited == Some(index) {
                view! { Editor(index = index, initial = group.clone(), editing = editing) }.into_any()
            } else {
                view! { GroupCard(index = index, group = group.clone(), editing = editing, locked = locked) }.into_any()
            });
        }
        if edited == Some(groups.len()) {
            cards.push(view! { Editor(index = groups.len(), initial = Group::default(), editing = editing) }.into_any());
        } else if cards.is_empty() {
            cards.push(muted(t("No groups yet.")));
        }
        cards
    };
    view! {
        row(class = "page-head") {
            column(class = "page-title") {
                box(class = "h1") {{t("Groups")}}
                text(class = "quiet") {{t("Connects several VPNs one after another. Each one still asks for its code or browser sign-in.")}}
            }
            Btn(class = "action", disabled = sig(move || locked.get()), on:click = move |_| editing.set(Some(groups.with_untracked(Vec::len)))) {
                {icon(PLUS, 16)} text {{t("New group")}}
            }
        }
        column(class = "stack") {{list}}
    }
}

#[component]
fn GroupCard(index: usize, group: Group, editing: RwSignal<Option<usize>>, locked: Memo<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let ids = group.members.clone();
    let members = Memo::new(move |_| store.profiles.with(|profiles| ids.iter()
        .filter_map(|id| profiles.iter().find(|profile| profile.id == *id).cloned()).collect::<Vec<_>>()));
    let name = group.name.clone();
    // Members still waiting, while this group is being connected.
    let waiting = Memo::new(move |_| store.queue.with(|queue| queue.as_ref().filter(|queue| queue.group == name).map(|queue| queue.pending.len())));
    let some_up = Memo::new(move |_| members.with(|members| members.iter().any(|profile| profile.managed.reconnect.is_some() || active(&profile.managed.state))));
    let all_up = Memo::new(move |_| members.with(|members| members.iter().all(live)));
    let fixed_now = sig(move || locked.get() || waiting.get().is_some());
    let title = group.name.clone();
    let connect = { let group = group.clone(); move || {
        store.review.set(None);
        store.queue.set(Some(Queue { group: group.name.clone(), pending: group.members.clone() }));
        store.settle();
    } };
    let disconnect = move || {
        store.queue.set(None);
        let up: Vec<Profile> = members.get_untracked().iter()
            .filter(|profile| profile.managed.reconnect.is_some() || active(&profile.managed.state)).map(|profile| profile.id).collect();
        store.perform("group", async move {
            store.run(move |controller| up.into_iter().try_for_each(|id| disconnect(controller, id))).await?;
            store.read_sessions().await
        });
    };
    let rows = move || {
        let members = members.get();
        if members.is_empty() {
            return vec![muted(t("This group has no connections."))];
        }
        members.into_iter().map(|profile| {
            let (id, light, status) = (profile.id, led(&profile), status_text(&profile));
            view! {
                row(class = "group-member") {
                    {light}
                    Btn(class = "link", on:click = move |_| store.open(id, Tab::Session)) {{chip(id)} text {{profile.name}}}
                    text(class = "quiet") {{status}}
                }
            }.into_any()
        }).collect::<Vec<_>>()
    };
    view! {
        column(class = "panel") {
            row(class = "traffic-head") {
                row(class = "h2 grow") {{icon(LAYERS, 17)} text {{group.name.clone()}}}
                Btn(class = "ghost", label = t("Edit group"), disabled = fixed_now, on:click = move |_| editing.set(Some(index))) {{icon(PENCIL, 14)}}
                Btn(class = "ghost danger", label = t("Delete group"), disabled = fixed_now,
                    on:click = move |_| store.confirm.set(Some(Confirm::RemoveGroup(index, title.clone())))) {{icon(TRASH_2, 14)}}
            }
            column(class = "group-members") {{rows}}
            row(class = "row end-row") {
                {move || waiting.get().map(|n| muted(count(n, "{n} connection waiting", "{n} connections waiting")))}
                if move || some_up.get() {
                    Btn(class = "ghost", disabled = sig(move || store.task.is_busy()), on:click = move |_| disconnect()) {{t("Disconnect group")}}
                }
                if move || waiting.get().is_some() {
                    Btn(class = "ghost", on:click = move |_| store.queue.set(None)) {{t("Stop connecting")}}
                } else {
                    Btn(class = "action small", disabled = sig(move || store.task.is_busy() || store.queue.with(Option::is_some) || all_up.get()),
                        on:click = { let connect = connect.clone(); move |_| connect() }) {{t("Connect group")}}
                }
            }
        }
    }
}

#[component]
fn Editor(index: usize, initial: Group, editing: RwSignal<Option<usize>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let name = RwSignal::new_local(initial.name);
    let members = RwSignal::new(initial.members);
    let field = NodeRef::new();
    focus_when_ready(field);
    let busy = sig(move || store.task.is_busy());
    let invalid = move || name.with(|name| name.trim().is_empty()) || members.with(Vec::is_empty);
    let save = move || {
        if store.task.busy.with_untracked(Option::is_some) || name.with_untracked(|name| name.trim().is_empty()) || members.with_untracked(Vec::is_empty) {
            return;
        }
        let group = Group { name: name.get_untracked(), members: members.get_untracked() };
        let mut groups = store.groups();
        if index < groups.len() { groups[index] = group } else { groups.push(group) }
        store.perform("groups", async move {
            store.run(move |controller| save_groups(controller, groups)).await?;
            editing.set(None);
            store.refresh().await
        });
    };
    let choices = store.profiles.get_untracked().iter().map(|profile| {
        let (id, name) = (profile.id, profile.name.clone());
        let position = Memo::new(move |_| members.with(|members| members.iter().position(|member| *member == id)));
        view! {
            // They connect in the order they were ticked.
            Tick(checked = sig(move || position.get().is_some()), disabled = busy, on_change = UnsyncCallback::new(move |on: bool| members.update(|members| {
                members.retain(|member| *member != id);
                if on { members.push(id) }
            }))) {
                row(class = "row") {{chip(id)} text {{name}} {move || position.get().map(|at| muted((at + 1).to_string()))}}
            }
        }.into_any()
    }).collect::<Vec<_>>();
    view! {
        column(class = "panel form") {
            Field(label = t("Name")) { TextBox(value = name, label = t("Name"), disabled = busy, node_ref = field, on_enter = UnsyncCallback::new(move |()| save())) }
            column(class = "group-picker") {
                text(class = "field-label") {{t("Connections, in the order you tick them")}}
                {choices}
            }
            row(class = "row end-row") {
                Btn(class = "ghost", on:click = move |_| editing.set(None)) {{t("Cancel")}}
                Btn(class = "action small", disabled = sig(move || busy.get() || invalid()), on:click = move |_| save()) {{t("Save")}}
            }
        }
    }
}
