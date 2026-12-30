//! The Events page: state changes already visible in the snapshot. No logs or answers are copied.

use super::{
    super::*,
    i18n::{mode_text, t, tf, tr},
    icons::{icon, PAUSE, PLAY, TRASH_2},
    state::{state_name, Store},
    widgets::*,
};
use zgui::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Category {
    Connection,
    SignIn,
    Routes,
    Dns,
    Errors,
}

impl Category {
    const ALL: [Self; 5] = [Self::Connection, Self::SignIn, Self::Routes, Self::Dns, Self::Errors];

    fn name(self) -> &'static str {
        match self {
            Self::Connection => "Connection",
            Self::SignIn => "Sign-in",
            Self::Routes => "Routes",
            Self::Dns => "DNS",
            Self::Errors => "Errors",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    id: u64,
    pub profile: Profile,
    pub name: String,
    pub time: u64,
    pub category: Category,
    pub detail: String,
}

/// What each connection looked like when it was last recorded.
#[derive(Default)]
pub struct Journal {
    known: HashMap<Profile, (ProfileView, Vec<MappingView>)>,
    count: u64,
}

impl Journal {
    /// Adds what changed, newest first, and drops removed connections. True when `events` changed.
    pub fn record(&mut self, events: &mut Vec<Entry>, profiles: &[ProfileView], mappings: &[MappingView], time: u64) -> bool {
        let mut added = Vec::new();
        for profile in profiles {
            let routes: Vec<MappingView> = mappings.iter().filter(|row| row.mapping.profile == profile.id).cloned().collect();
            let before = self.known.get(&profile.id);
            if before.is_some_and(|(old, old_routes)| old == profile && *old_routes == routes) {
                continue;
            }
            let old = before.map(|(old, _)| old);
            let mut record = |category: Category, detail: String| {
                self.count += 1;
                added.push(Entry { id: self.count, profile: profile.id, name: profile.name.clone(), time, category, detail });
            };
            let session = &profile.managed;
            if old.is_none_or(|old| old.managed.state != session.state || old.managed.mode != session.mode || old.managed.detail != session.detail) {
                let mut status = t(state_name(&session.state));
                if let Some(mode) = session.mode.as_deref().filter(|_| session.state == "connected") {
                    status = format!("{status} · {}", mode_text(mode));
                }
                if !session.detail.is_empty() {
                    status = format!("{status} — {}", tr(&session.detail));
                }
                record(if session.state == "failed" { Category::Errors } else { Category::Connection }, status);
            }
            if let Some(prompt) = &session.prompt {
                if old.and_then(|old| old.managed.prompt.as_ref()).is_none_or(|known| known.kind != prompt.kind) {
                    record(Category::SignIn, t("Needs input"));
                }
            }
            if let Some(notice) = &session.notice {
                if old.and_then(|old| old.managed.notice.as_ref()) != Some(notice) {
                    record(Category::Errors, tr(notice));
                }
            }
            if before.map_or(!routes.is_empty(), |(_, old)| *old != routes) {
                let blocked = routes.iter().filter(|row| row.mapping.blocked.is_some()).count();
                let translated = routes.iter().filter(|row| row.mapping.blocked.is_none() && row.mapping.alias.is_some()).count();
                let mut counts = vec![tf("{n} direct", &[("n", &(routes.len() - blocked - translated))]), tf("{n} translated", &[("n", &translated)])];
                if blocked > 0 {
                    counts.push(tf("{n} blocked", &[("n", &blocked)]));
                }
                record(Category::Routes, counts.join(" · "));
            }
            let dns = &profile.dns;
            if old.map_or(!dns.config.servers.is_empty() || dns.blocked.is_some(), |old| old.dns != *dns) {
                match &dns.blocked {
                    Some(reason) => record(Category::Errors, tr(reason)),
                    None => {
                        let names: Vec<String> = dns.config.suffixes.iter().cloned().chain(dns.config.servers.iter().map(ToString::to_string)).collect();
                        record(Category::Dns, if names.is_empty() { t("Off") } else { names.join(" · ") });
                    }
                }
            }
            self.known.insert(profile.id, (profile.clone(), routes));
        }
        let listed = |id: &Profile| profiles.iter().any(|profile| profile.id == *id);
        let before = self.known.len();
        self.known.retain(|id, _| listed(id));
        if added.is_empty() && before == self.known.len() {
            return false;
        }
        events.retain(|entry| listed(&entry.profile));
        events.splice(0..0, added);
        events.truncate(300);
        true
    }
}

#[component]
pub fn EventsPage() -> impl IntoView {
    let store = expect_context::<Store>();
    let vpn = RwSignal::new_local(String::new());
    let category = RwSignal::new_local(String::new());
    let paused: RwSignal<Option<Vec<Entry>>> = RwSignal::new(None);
    let rows = move || {
        let (vpn, category) = (vpn.get(), category.get());
        paused.get().unwrap_or_else(|| store.events.get()).into_iter()
            .filter(|row| (vpn.is_empty() || row.profile.to_string() == vpn) && (category.is_empty() || row.category.name() == category))
            .collect::<Vec<_>>()
    };
    let connections = sig(move || {
        let mut options = vec![(String::new(), t("All connections"))];
        store.profiles.with(|profiles| options.extend(profiles.iter().map(|profile| (profile.id.to_string(), profile.name.clone()))));
        options
    });
    let kinds = fixed(std::iter::once((String::new(), t("All events")))
        .chain(Category::ALL.iter().map(|entry| (entry.name().to_owned(), t(entry.name())))).collect::<Vec<_>>());
    view! {
        row(class = "page-head") {
            box(class = "h1") {{t("Events")}}
            Btn(class = "ghost", on:click = move |_| paused.set(match paused.get_untracked() { Some(_) => None, None => Some(store.events.get_untracked()) })) {
                {move || if paused.with(Option::is_some) { icon(PLAY, 14) } else { icon(PAUSE, 14) }}
                text {{move || t(if paused.with(Option::is_some) { "Resume" } else { "Pause" })}}
            }
        }
        column(class = "panel") {
            row(class = "row") {
                Pick(value = vpn, options = connections, label = t("Connection"))
                Pick(value = category, options = kinds, label = t("Event type"))
                Btn(class = "link", on:click = move |_| { store.events.set(Vec::new()); paused.set(None); }) {{icon(TRASH_2, 14)} text {{t("Clear")}}}
            }
            column(class = "event-list") {
                for entry in rows, key = |entry: &Entry| entry.id {
                    row(class = "event") {
                        text(class = "event-time") {{local_time(entry.time)}}
                        text(class = format!("event-name {}", tone(entry.profile))) {{entry.name.clone()}}
                        text(class = if entry.category == Category::Errors { "event-kind warn" } else { "event-kind quiet" }) {{t(entry.category.name())}}
                        text(class = "event-detail") {{entry.detail.clone()}}
                    }
                }
            }
            {move || rows().is_empty().then(|| muted(t("Nothing yet.")))}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{super::state::sample, *};

    #[test]
    fn events_record_changes_once_and_forget_removed_connections() {
        let (mut journal, mut events) = (Journal::default(), Vec::new());
        let mut vpn = sample(1, "idle");
        assert!(journal.record(&mut events, std::slice::from_ref(&vpn), &[], 1));
        assert!(!journal.record(&mut events, std::slice::from_ref(&vpn), &[], 2));
        vpn.managed.state = "failed".into();
        vpn.managed.detail = "The VPN disconnected.".into();
        assert!(journal.record(&mut events, std::slice::from_ref(&vpn), &[], 3));
        assert_eq!((events.len(), events[0].category, events[0].time), (2, Category::Errors, 3));
        assert_eq!(events[0].detail, "Failed — The VPN disconnected.");
        vpn.managed.prompt = prompt_of("Two-factor authentication token:");
        journal.record(&mut events, std::slice::from_ref(&vpn), &[], 4);
        assert_eq!(events[0].category, Category::SignIn);
        assert!(!events.iter().any(|entry| entry.detail.contains("token")));
        assert!(journal.record(&mut events, &[], &[], 5));
        assert!(events.is_empty());
    }
}
