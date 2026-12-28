//! Controls and formatting shared by the pages.

use super::{
    super::*,
    i18n::t,
    icons::{icon, CHEVRON_DOWN},
    state::state_name,
};
use zgui::{
    prelude::*,
    reactive::{enter_non_reactive_zone, LocalStorage, RenderEffect, StoredValue, UnsyncCallback},
    view::{A11yBinding, Attrs, Children, ChildrenFn, Classes},
    vocab::{Role, Toggled},
};
pub use zgui_ui::prelude::Binding;
use zgui_ui::prelude::{CheckboxProps, Checked, InputProps, SelectContentProps, SelectItemProps, SelectProps, SelectTriggerProps};

/// Erases the type of a view, so different ones fit in one place.
pub trait IntoAny {
    fn into_any(self) -> AnyView;
}

impl<V: IntoView> IntoAny for V {
    fn into_any(self) -> AnyView {
        AnyView::new(self)
    }
}

/// A computed component property.
pub fn sig<T: Clone + 'static>(value: impl Fn() -> T + 'static) -> Signal<T, LocalStorage> {
    Signal::derive_local(value)
}

/// A component property that never changes.
pub fn fixed<T: Clone + 'static>(value: T) -> Signal<T, LocalStorage> {
    Signal::stored_local(value)
}

/// Runs now and again when what it reads changes, for as long as its component lives.
pub fn effect<T: 'static>(work: impl FnMut(Option<T>) -> T + 'static) {
    let _ = StoredValue::new_local(RenderEffect::new(work));
}

/// Reads without subscribing, for handlers.
pub fn untrack<T>(read: impl FnOnce() -> T) -> T {
    let _zone = enter_non_reactive_zone();
    read()
}

/// Repeats work until the component that asked for it goes away.
pub fn every(period: Duration, work: impl FnMut() + 'static) {
    let _ = StoredValue::new_local(set_interval(period, work));
}

/// `ghost`, `action`, `link` and the rest are classes of the style sheet.
#[component]
pub fn Btn(
    #[prop(into, default = Signal::stored_local(false))] disabled: Signal<bool, LocalStorage>,
    #[prop(into, optional)] label: Option<String>,
    #[prop(into, optional)] class: Classes,
    #[prop(attrs)] attrs: Attrs,
    children: Children,
) -> impl IntoView {
    let semantics = A11yBinding::new(Role::Button).disabled(move || disabled.get()).step(move |a11y| match &label {
        Some(label) => a11y.label(label.clone()),
        None => a11y,
    });
    let own = Attrs::new().state(UiState::DISABLED, move || disabled.get()).a11y_from(semantics);
    view! {
        control(class = "btn", tabindex = Focus::Sequential, {..own}, {..attrs}, class = class) {
            {children.into_view_once()}
        }
    }
}

/// A drop-down list. Options are values with their names.
#[component]
pub fn Pick(
    value: RwSignal<String, LocalStorage>,
    options: Signal<Vec<(String, String)>, LocalStorage>,
    #[prop(into, default = Signal::stored_local(false))] disabled: Signal<bool, LocalStorage>,
    /// Values shown but not selectable.
    #[prop(into, default = Signal::stored_local(Vec::new()))] unavailable: Signal<Vec<String>, LocalStorage>,
    #[prop(into)] label: String,
    #[prop(optional)] on_pick: Option<UnsyncCallback<String>>,
) -> impl IntoView {
    let shown = move || {
        let value = value.get();
        options.with(|options| options.iter().find(|(id, _)| *id == value).or(options.first()).map(|(_, name)| name.clone())).unwrap_or_default()
    };
    let picked = UnsyncCallback::new(move |next: String| {
        value.set(next.clone());
        if let Some(tell) = on_pick {
            tell.run(next);
        }
    });
    view! {
        Select(value = value, on_change = picked) {
            SelectTrigger(disabled = disabled, label = label, class = "pick") { text(class = "pick-text") {{shown}} }
            SelectContent() {
                {move || options.get().into_iter().map(|(id, name)| {
                    let blocked = unavailable.with(|list| list.contains(&id));
                    view! { SelectItem(value = id, text = name.clone(), disabled = fixed(blocked)) {{name.clone()}} }.into_any()
                }).collect::<Vec<_>>()}
            }
        }
    }
}

/// A tick box with its text. The text toggles it too.
#[component]
pub fn Tick(
    checked: Signal<bool, LocalStorage>,
    #[prop(into, default = Signal::stored_local(false))] disabled: Signal<bool, LocalStorage>,
    on_change: UnsyncCallback<bool>,
    children: Children,
) -> impl IntoView {
    let words = NodeRef::new();
    view! {
        row(class = "check", class:off = move || disabled.get()) {
            Checkbox(disabled = disabled, labelled_by = words,
                checked = Binding::controlled(sig(move || Checked::from(checked.get())), move |next: Checked| on_change.run(next.is_checked())))
            box(node_ref = words, class = "check-text", on:click = move |_| if !disabled.get_untracked() { on_change.run(!checked.get_untracked()) }) {
                {children.into_view_once()}
            }
        }
    }
}

/// A one-line text field. Enter submits when `on_enter` is given.
#[component]
pub fn TextBox(
    value: RwSignal<String, LocalStorage>,
    #[prop(into)] label: String,
    #[prop(into, optional)] placeholder: Option<String>,
    #[prop(into, default = Signal::stored_local(false))] disabled: Signal<bool, LocalStorage>,
    #[prop(default = false)] secret: bool,
    #[prop(optional)] on_enter: Option<UnsyncCallback<()>>,
    #[prop(optional)] node_ref: Option<NodeRef>,
    #[prop(into, optional)] class: Classes,
) -> impl IntoView {
    let node = node_ref.unwrap_or_default();
    view! {
        Input(value = value, label = label, placeholder = fixed(placeholder), disabled = disabled, secure = fixed(secret), node_ref = node, class = class,
            on:key_down = move |ev| if ev.key == Key::Named(NamedKey::Enter) {
                if let Some(submit) = on_enter {
                    submit.run(());
                }
            })
    }
}

/// A label above its control.
#[component]
pub fn Field(#[prop(into)] label: String, #[prop(into, optional)] class: Classes, children: Children) -> impl IntoView {
    view! {
        column(class = "field", class = class) {
            text(class = "field-label") {{label}}
            {children.into_view_once()}
        }
    }
}

/// Segmented choice, one of a few.
#[component]
pub fn Choice(
    value: Signal<String, LocalStorage>,
    options: Vec<(String, String)>,
    #[prop(into)] label: String,
    on_pick: UnsyncCallback<String>,
) -> impl IntoView {
    let buttons = options.into_iter().map(|(id, name)| {
        let (shown, picked) = (id.clone(), id);
        let on = Memo::new(move |_| value.get() == shown);
        view! {
            control(class = "choice-button", class:on = move || on.get(), tabindex = Focus::Sequential, a11y:role = Role::RadioButton,
                a11y:toggled = move || toggled(on.get()), on:click = move |_| on_pick.run(picked.clone())) {{name}}
        }.into_any()
    }).collect::<Vec<_>>();
    view! { row(class = "choice", a11y:role = Role::RadioGroup, a11y:label = label) {{buttons}} }
}

/// Copies a value and says so for a moment.
#[component]
pub fn Copy(#[prop(into)] value: String) -> impl IntoView {
    let label = RwSignal::new("Copy");
    let clipboard = use_clipboard();
    let timers = Timers::current();
    let waiting = StoredValue::new_local(None);
    view! {
        Btn(class = "link", on:click = move |_| {
            clipboard.set_text(ClipboardKind::Standard, value.clone());
            label.set("Copied");
            waiting.set_value(timers.as_ref().map(|timers| timers.set_timeout(Duration::from_millis(1200), move || label.set("Copy"))));
        }) { text {{move || t(label.get())}} }
    }
}

/// A folding row: its heading is a button.
#[component]
pub fn Fold(open: RwSignal<bool>, heading: AnyView, children: ChildrenFn) -> impl IntoView {
    view! {
        column(class = "fold") {
            Btn(class = "fold-head", on:click = move |_| open.update(|open| *open = !*open)) {
                box(class = "fold-mark", class:open = move || open.get()) {{icon(CHEVRON_DOWN, 13)}}
                {heading}
            }
            if move || open.get() { {children.view()} }
        }
    }
}

pub fn toggled(on: bool) -> Toggled {
    if on { Toggled::True } else { Toggled::False }
}

pub fn muted(words: String) -> AnyView {
    view! { text(class = "quiet") {{words}} }.into_any()
}

pub fn note(words: String) -> AnyView {
    view! { text(class = "note") {{words}} }.into_any()
}

pub fn alert(words: String) -> AnyView {
    view! { text(class = "alert", a11y:role = Role::Alert) {{words}} }.into_any()
}

pub fn code(words: impl Into<String>) -> AnyView {
    let words = words.into();
    view! { text(class = "code") {{words}} }.into_any()
}

/// One line of a list of facts: what it is, and its value.
pub fn fact(name: &str, value: AnyView) -> AnyView {
    let name = t(name);
    view! { row(class = "fact") { text(class = "fact-name") {{name}} row(class = "fact-value") {{value}} } }.into_any()
}

pub fn said(words: impl Into<String>) -> AnyView {
    let words = words.into();
    view! { text {{words}} }.into_any()
}

/// The status light of a connection.
pub fn led(profile: &ProfileView) -> AnyView {
    let class = format!("led {}{}", shown_state(profile), if profile.managed.prompt.is_some() { " ask" } else { "" });
    view! { box(class = class) }.into_any()
}

/// A tunnel started outside this app counts as connected.
pub fn shown_state(profile: &ProfileView) -> &str {
    if profile.external && !super::state::active(&profile.managed.state) { "connected" } else { &profile.managed.state }
}

/// What the state of a connection is called wherever connections are listed.
pub fn status_text(profile: &ProfileView) -> String {
    let session = &profile.managed;
    if session.prompt.is_some() {
        t("Needs input")
    } else if let Some(label) = profile.external_label.filter(|_| profile.external) {
        t(label)
    } else if session.reconnect.is_some() {
        t("Reconnecting")
    } else {
        match session.mode.as_deref().filter(|_| session.state == "connected") {
            Some(mode) => format!("{} · {}", t(state_name(&session.state)), super::i18n::mode_text(mode)),
            None => t(state_name(&session.state)),
        }
    }
}

/// Colour class of a connection: eight tones, repeating by slot number.
pub fn tone(profile: Profile) -> &'static str {
    const TONES: [&str; 8] = ["tone-0", "tone-1", "tone-2", "tone-3", "tone-4", "tone-5", "tone-6", "tone-7"];
    TONES[usize::from(profile.number().saturating_sub(1) % 8)]
}

pub fn chip(profile: Profile) -> AnyView {
    let class = format!("chip {}", tone(profile));
    view! { box(class = class) }.into_any()
}

pub fn origin_name(origin: Origin) -> &'static str {
    match origin {
        Origin::Manual => "yours",
        Origin::Detected => "gateway",
        Origin::Learned => "learned",
        Origin::Session => "this session",
    }
}

pub fn origin_tag(origin: Origin) -> AnyView {
    let class = match origin {
        Origin::Manual => "tag manual",
        Origin::Detected => "tag detected",
        Origin::Learned => "tag learned",
        Origin::Session => "tag session",
    };
    let name = t(origin_name(origin));
    view! { text(class = class) {{name}} }.into_any()
}

pub const KINDS: [(VpnKind, &str, &str, &str); 2] = [
    (VpnKind::Fortinet, "fortinet", "Fortinet SSL VPN", "Forti"),
    (VpnKind::OpenVpn, "openvpn", "OpenVPN", "OpenVPN"),
];

pub fn kind_short(kind: VpnKind) -> &'static str {
    KINDS.iter().find(|(known, ..)| *known == kind).map_or("", |(.., short)| short)
}

/// Puts the cursor in a field once it is on screen.
pub fn focus_when_ready(field: NodeRef) {
    let _ = StoredValue::new_local(set_timeout(Duration::from_millis(30), move || field.focus()));
}

/// Lists typed with spaces, commas or new lines.
pub fn words(text: &str) -> Vec<String> {
    text.split(|c: char| c.is_whitespace() || c == ',').filter(|word| !word.is_empty()).map(str::to_owned).collect()
}

/// 1234567 → "1.2 MB".
pub fn bytes(value: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let (mut value, mut unit) = (value, 0);
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if value >= 100.0 || unit == 0 { format!("{value:.0} {}", UNITS[unit]) } else { format!("{value:.1} {}", UNITS[unit]) }
}

pub fn rate(value: Option<f64>) -> String {
    value.map_or_else(|| "–".to_owned(), |value| format!("{}/s", bytes(value)))
}

/// Seconds → "1 h 05 min", "4 min", "12 s".
pub fn duration(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{} min", seconds / 60),
        _ => format!("{} h {:02} min", seconds / 3600, seconds / 60 % 60),
    }
}

/// The time of day where the user is.
pub fn local_time(milliseconds: u64) -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::{FILETIME, SYSTEMTIME},
            System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
        };
        // 100 ns units since 1601.
        let ticks = (milliseconds + 11_644_473_600_000) * 10_000;
        let file = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
        // SAFETY: plain values in, plain values out; every pointer is to a local.
        unsafe {
            let (mut utc, mut local): (SYSTEMTIME, SYSTEMTIME) = (std::mem::zeroed(), std::mem::zeroed());
            if FileTimeToSystemTime(&file, &mut utc) != 0 && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0 {
                return format!("{:02}:{:02}:{:02}", local.wHour, local.wMinute, local.wSecond);
            }
        }
    }
    let seconds = milliseconds / 1000 % 86_400;
    format!("{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_and_times_read_easily() {
        assert_eq!(bytes(999.0), "999 B");
        assert_eq!(bytes(1_234_567.0), "1.2 MB");
        assert_eq!(bytes(250_000.0), "250 KB");
        assert_eq!(rate(None), "–");
        assert_eq!(rate(Some(0.0)), "0 B/s");
        assert_eq!((duration(12), duration(240), duration(3_900)), ("12 s".into(), "4 min".into(), "1 h 05 min".into()));
        assert_eq!(words("a, b\n c,,"), ["a", "b", "c"]);
        let time = local_time(1_700_000_000_000);
        assert!(time.len() == 8 && time.ends_with(":20"), "{time}");
    }

    #[test]
    fn tones_repeat_every_eight_slots() {
        let of = |slot: &str| tone(slot.parse().unwrap());
        assert_eq!((of("vpn1"), of("vpn8"), of("vpn9")), ("tone-0", "tone-7", "tone-0"));
    }
}
