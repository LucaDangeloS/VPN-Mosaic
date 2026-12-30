//! Traffic charts: download filled in the connection's colour, upload as a dashed line.

use super::{
    super::*,
    i18n::{t, tf},
    state::Store,
    widgets::*,
};
use zgui::{
    canvas::{Brush, ShapeBuilder},
    elements::kurbo::{BezPath, Stroke},
    prelude::*,
    reactive::{LocalStorage, Owner},
    view::{Anchor, BuildCx, DomHandle, NodeId, View},
    vocab::Role,
};

pub type History = Vec<Option<[f64; 2]>>;

/// The newest `seconds` samples, padded with gaps so the newest is always at the right edge.
fn window(history: &[Option<[f64; 2]>], seconds: usize) -> History {
    let recent = &history[history.len().saturating_sub(seconds)..];
    std::iter::repeat_n(None, seconds - recent.len()).chain(recent.iter().copied()).collect()
}

/// Stretches with samples. A missing sample breaks the line: a gap, not zero.
fn runs(history: &[Option<[f64; 2]>]) -> Vec<Vec<(usize, [f64; 2])>> {
    let mut found = vec![Vec::new()];
    for (index, sample) in history.iter().enumerate() {
        match sample {
            Some(sample) => found.last_mut().expect("never empty").push((index, *sample)),
            None => found.push(Vec::new()),
        }
    }
    found.retain(|run| !run.is_empty());
    found
}

/// The smallest 1, 2 or 5 × 10ⁿ bytes/s at or above the value: a scale top that reads easily.
fn nice_scale(value: f64) -> f64 {
    let magnitude = 10f64.powf(value.max(1000.0).log10().floor());
    [1.0, 2.0, 5.0, 10.0].into_iter().map(|step| step * magnitude).find(|top| *top >= value).unwrap_or(10.0 * magnitude)
}

fn peak(history: &[Option<[f64; 2]>]) -> f64 {
    history.iter().flatten().fold(0.0, |peak: f64, sample| peak.max(sample[0]).max(sample[1]))
}

/// Newest sample last. Before a tunnel started it contributes nothing; a missing sample within a
/// tunnel's history makes the sum unknown.
pub fn aggregate(flows: &[TrafficView], seconds: usize) -> History {
    (1..=seconds).rev().map(|ago| {
        let mut sum = None;
        for flow in flows.iter().filter(|flow| flow.history.len() >= ago) {
            let sample = flow.history[flow.history.len() - ago]?;
            let total = sum.get_or_insert([0.0, 0.0]);
            total[0] += sample[0];
            total[1] += sample[1];
        }
        sum
    }).collect()
}

/// Gives a canvas a lifetime of its own. zgui rebuilds a view in place when the closure around it
/// runs again, but a canvas's size belongs to that closure and is gone by then: drawing panics.
struct Kept<V>(V);

struct KeptState<S> {
    // Dropped before the owner of what it reads.
    view: S,
    owner: Owner,
}

impl<V: View> View for Kept<V> {
    type State = KeptState<V::State>;

    fn build(self, cx: &mut BuildCx<'_>) -> Self::State {
        // Without a parent: only this state ends it.
        let owner = Owner::default();
        let view = self.0.build(&mut BuildCx::new(cx.dom(), cx.host(), &owner, cx.document()));
        KeptState { view, owner }
    }

    fn rebuild(self, state: &mut Self::State, cx: &mut BuildCx<'_>) {
        self.0.rebuild(&mut state.view, &mut BuildCx::new(cx.dom(), cx.host(), &state.owner, cx.document()));
    }
}

impl<S: Anchor> Anchor for KeptState<S> {
    fn mount(&mut self, dom: &DomHandle, parent: NodeId, before: Option<NodeId>) {
        self.view.mount(dom, parent, before);
    }

    fn unmount(&mut self, dom: &DomHandle) {
        self.view.unmount(dom);
    }

    fn first_node(&self) -> Option<NodeId> {
        self.view.first_node()
    }
}

/// Each colour is a layer of its own, painted with the colour its class gives it.
#[component]
pub fn Sparkline(
    history: Signal<History, LocalStorage>,
    seconds: Signal<usize, LocalStorage>,
    tone: Signal<String, LocalStorage>,
    #[prop(into)] height: u16,
    /// Grid lines and a round scale, for the large chart.
    #[prop(default = false)] grid: bool,
) -> impl IntoView {
    let samples = Memo::new(move |_| window(&history.get(), seconds.get()));
    let top = move |samples: &History| if grid { nice_scale(peak(samples)) } else { peak(samples).max(1024.0) / 0.94 };
    let label = move || {
        let last = samples.with(|samples| samples.last().copied().flatten());
        tf("Traffic, last {n} seconds: {down} down, {up} up",
            &[("n", &seconds.get()), ("down", &rate(last.map(|last| last[0]))), ("up", &rate(last.map(|last| last[1])))])
    };
    let lines = Kept(zgui::elements::canvas().class("spark-grid").draw(move |cx| {
        let (width, height) = (f64::from(cx.size.width.0), f64::from(cx.size.height.0));
        let mut line = |from: (f64, f64), to: (f64, f64), dashed: bool| {
            let mut path = BezPath::new();
            path.move_to(from);
            path.line_to(to);
            let style = if dashed { Stroke::new(1.0).with_dashes(0.0, [2.0, 3.0]) } else { Stroke::new(1.0) };
            cx.scene.push(ShapeBuilder::new(path).stroke_styled(Brush::Inherited { alpha: 1.0 }, style).build());
        };
        if grid {
            for part in 0..4 {
                let y = (height * f64::from(part) / 4.0).max(0.5);
                line((0.0, y), (width, y), true);
            }
            for part in 1..5 {
                let x = width * f64::from(part) / 5.0;
                line((x, 0.0), (x, height), true);
            }
        }
        line((0.0, height - 0.5), (width, height - 0.5), false);
    }).into_view());
    let series = move |which: usize| move |cx: &mut DrawCx<'_>| {
        let (width, height) = (f64::from(cx.size.width.0), f64::from(cx.size.height.0));
        let _ = samples.try_with(|samples| {
            let top = top(samples);
            let x = |index: usize| index as f64 / (samples.len().max(2) - 1) as f64 * width;
            let y = |value: f64| (height - value / top * height).min(height - 0.5).max(1.0);
            for run in runs(samples) {
                let mut line = BezPath::new();
                for (position, (index, sample)) in run.iter().enumerate() {
                    let point = (x(*index), y(sample[which]));
                    if position == 0 { line.move_to(point) } else { line.line_to(point) }
                }
                let (first, last) = (x(run[0].0), x(run[run.len() - 1].0));
                if run.len() == 1 {
                    line.line_to((first + 1.0, y(run[0].1[which])));
                }
                if which == 0 {
                    let mut area = line.clone();
                    area.line_to((last, height));
                    area.line_to((first, height));
                    area.close_path();
                    cx.scene.push(ShapeBuilder::new(area).fill(Brush::Inherited { alpha: 0.14 }).build());
                    cx.scene.push(ShapeBuilder::new(line).stroke(Brush::Inherited { alpha: 1.0 }, 1.8).build());
                } else {
                    let style = Stroke::new(1.5).with_dashes(0.0, [5.0, 2.0]);
                    cx.scene.push(ShapeBuilder::new(line).stroke_styled(Brush::Inherited { alpha: 1.0 }, style).build());
                }
            }
        });
    };
    let layer = move |tone: &str, which: usize| {
        let class = format!("spark-layer {tone}");
        let drawing = Kept(zgui::elements::canvas().class("spark-canvas").draw(series(which)).into_view());
        view! { box(class = class) {{drawing}} }.into_any()
    };
    view! {
        box(class = "spark", style = format!("height:{height}px"), a11y:role = Role::Image, a11y:label = label) {
            {lines}
            {move || layer(&tone.get(), 0)}
            {move || layer(upload_class(&tone.get()), 1)}
        }
    }
}

/// Upload takes another colour next to the connections whose own is as green as it.
pub fn upload_class(tone: &str) -> &'static str {
    if matches!(tone, "tone-1" | "tone-5" | "tone-6") { "upload-alt" } else { "upload" }
}

/// The chart with its scale, time axis and a probe that follows the pointer or the arrow keys.
#[component]
pub fn TrafficChart(
    history: Signal<History, LocalStorage>,
    seconds: Signal<usize, LocalStorage>,
    tone: Signal<String, LocalStorage>,
    #[prop(default = true)] legend: bool,
) -> impl IntoView {
    // Seconds ago.
    let cursor: RwSignal<Option<usize>> = RwSignal::new(None);
    let age = move || cursor.get().unwrap_or(0).min(seconds.get() - 1);
    let top = Memo::new(move |_| nice_scale(peak(&window(&history.get(), seconds.get()))));
    let reading = move || {
        let age = age();
        let time = if age == 0 { t("now") } else { tf("{n} s ago", &[("n", &age)]) };
        let sample = history.with(|history| history.len().checked_sub(age + 1).and_then(|index| history[index]));
        let values = sample.map_or_else(|| t("No sample"), |sample| format!("↓ {}   ↑ {}", rate(Some(sample[0])), rate(Some(sample[1]))));
        (time, values)
    };
    let scale = [1.0, 0.5, 0.0].map(|part| view! { text {{move || rate(Some(top.get() * part))}} }.into_any());
    let axis = move || {
        let seconds = seconds.get();
        let mut marks: Vec<AnyView> = (1..=5).rev().map(|part| {
            let at = part * seconds / 5;
            said(if seconds == 60 { format!("−{at} s") } else { tf("-{n} min", &[("n", &(at / 60))]) })
        }).collect();
        marks.push(said(t("now")));
        marks
    };
    let plot = NodeRef::new();
    view! {
        row(class = "chart") {
            column(class = "chart-scale quiet") {{scale.into_iter().collect::<Vec<_>>()}}
            column(class = "chart-main") {
                control(class = "plot", node_ref = plot, tabindex = Focus::Sequential, a11y:role = Role::Slider,
                    a11y:label = move || { let (time, values) = reading(); format!("{}: {time} {values}", t("Traffic history")) },
                    on:focus_out = move |_| cursor.set(None),
                    on:key_down = move |ev| {
                        let Key::Named(key) = &ev.key else { return };
                        let (now, last) = (cursor.get_untracked().unwrap_or(0), seconds.get_untracked() - 1);
                        cursor.set(match key {
                            NamedKey::ArrowLeft => Some((now + 1).min(last)),
                            NamedKey::ArrowRight => Some(now.saturating_sub(1)),
                            NamedKey::Home => Some(last),
                            NamedKey::End => Some(0),
                            NamedKey::Escape => None,
                            _ => return,
                        });
                    },
                    on:pointer_move = move |ev| {
                        let Some(bounds) = plot.window_bounds() else { return };
                        let scale = plot.scale();
                        let (left, width) = (bounds.origin.x.0 / scale, bounds.size.width.0 / scale);
                        if width > 0.0 {
                            let last = seconds.get_untracked() - 1;
                            let ago = (left + width - ev.position.x.0) / width * last as f32;
                            cursor.set(Some((ago.round().max(0.0) as usize).min(last)));
                        }
                    },
                    on:pointer_leave = move |_| cursor.set(None)) {
                    Sparkline(history = history, seconds = seconds, tone = tone, height = 110u16, grid = true)
                    if move || cursor.with(Option::is_some) {
                        box(class = "probe", style = move || Some(format!("right:{:.2}%", age() as f64 * 100.0 / (seconds.get() - 1) as f64))) {
                            column(class = "probe-text", class:left = move || age() < seconds.get() / 2) {
                                text {{move || reading().0}}
                                text {{move || reading().1}}
                            }
                        }
                    }
                }
                row(class = "traffic-axis quiet") {{axis}}
                {legend.then(|| view! {
                    row(class = "chart-legend quiet") {
                        row(class = "key") { {move || { let class = format!("key-down {}", tone.get()); view! { box(class = class) }.into_any() }} text {{t("Download")}} }
                        row(class = "key") { {move || { let class = format!("key-up {}", upload_class(&tone.get())); view! { box(class = class) }.into_any() }} text {{t("Upload")}} }
                    }
                })}
            }
        }
    }
}

/// Session tab: rates, the last five minutes, totals and uptime.
#[component]
pub fn TrafficPanel(profile: Profile) -> impl IntoView {
    let store = expect_context::<Store>();
    let flow = Memo::new(move |_| store.traffic_of(profile));
    let known = Memo::new(move |_| flow.with(Option::is_some));
    let read = move |of: fn(&TrafficView) -> String| flow.with(|flow| flow.as_ref().map(of).unwrap_or_default());
    view! {
        if move || known.get() {
            column(class = "panel") {
                row(class = "traffic-head") {
                    box(class = "h2") {{t("Traffic")}}
                    row(class = "rates") {
                        text {{move || format!("↓ {}", read(|flow| rate(flow.down)))}}
                        text {{move || format!("↑ {}", read(|flow| rate(flow.up)))}}
                    }
                }
                TrafficChart(history = sig(move || flow.with(|flow| flow.as_ref().map(|flow| flow.history.clone()).unwrap_or_default())),
                    seconds = fixed(300), tone = fixed(tone(profile).to_owned()))
                column(class = "facts") {
                    {fact("This session", view! { text {{move || read(|flow| format!("↓ {} · ↑ {}", bytes(flow.total_down as f64), bytes(flow.total_up as f64)))}} }.into_any())}
                    {fact("Connected for", view! { text {{move || read(|flow| flow.connected_since
                        .map_or_else(|| "–".to_owned(), |since| duration((unix_millis() / 1000).saturating_sub(since))))}} }.into_any())}
                    {fact("Helper", view! { text(class:warn = move || flow.with(|flow| flow.as_ref().is_some_and(|flow| !flow.healthy))) {
                        {move || read(|flow| t(if flow.healthy { "Reporting" } else { "No samples for a few seconds. The tunnel may be stuck." }))}
                    } }.into_any())}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(history: History) -> TrafficView {
        TrafficView { profile: "vpn1".parse().unwrap(), history, down: None, up: None, total_down: 0, total_up: 0, connected_since: None, healthy: true }
    }

    #[test]
    fn combined_traffic_lines_up_on_the_newest_sample() {
        let flows = [flow(vec![Some([1.0, 2.0]), Some([3.0, 4.0])]), flow(vec![Some([10.0, 20.0])])];
        assert_eq!(aggregate(&flows, 3), [None, Some([1.0, 2.0]), Some([13.0, 24.0])]);
        let missing = [flow(vec![Some([1.0, 1.0]), None]), flow(vec![Some([1.0, 1.0]), Some([1.0, 1.0])])];
        assert_eq!(aggregate(&missing, 2), [Some([2.0, 2.0]), None]);
    }

    #[test]
    fn gaps_break_the_line_and_the_scale_is_round() {
        assert_eq!(window(&[Some([1.0, 0.0])], 3), [None, None, Some([1.0, 0.0])]);
        assert_eq!(window(&[None, Some([1.0, 0.0])], 1), [Some([1.0, 0.0])]);
        let found = runs(&[Some([1.0, 0.0]), None, None, Some([2.0, 0.0]), Some([3.0, 0.0])]);
        assert_eq!(found.iter().map(Vec::len).collect::<Vec<_>>(), [1, 2]);
        assert_eq!((nice_scale(0.0), nice_scale(1_500.0), nice_scale(5_000.0), nice_scale(51_000.0)), (1_000.0, 2_000.0, 5_000.0, 100_000.0));
    }
}
