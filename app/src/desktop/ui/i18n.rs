//! UI language. Text is written in English and looked up in `spanish.rs`; missing entries stay
//! in English.

use super::spanish::{PATTERNS, WORDS};
use regex::Regex;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        LazyLock,
    },
};

pub const LANGUAGES: [(&str, &str); 2] = [("en", "English"), ("es", "Español")];

static SPANISH: AtomicBool = AtomicBool::new(false);
static DICTIONARY: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| WORDS.iter().copied().collect());
static MESSAGES: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    PATTERNS.iter().map(|(pattern, text)| (Regex::new(pattern).expect("a valid message pattern"), *text)).collect()
});

/// Sets the language for all text looked up from now on: the saved choice, else the installer's,
/// else the system's.
pub fn set_language(saved: &str, installer: Option<&str>, system: &str) {
    SPANISH.store(resolve(saved, installer, system) == "es", Ordering::Relaxed);
}

pub fn spanish() -> bool {
    SPANISH.load(Ordering::Relaxed)
}

pub fn resolve(saved: &str, installer: Option<&str>, system: &str) -> &'static str {
    for candidate in [saved, installer.unwrap_or_default(), system] {
        match candidate.get(..2).unwrap_or_default().to_ascii_lowercase().as_str() {
            "en" => return "en",
            "es" => return "es",
            _ => (),
        }
    }
    "en"
}

pub fn t(text: &str) -> String {
    if spanish() { DICTIONARY.get(text).copied().unwrap_or(text).to_owned() } else { text.to_owned() }
}

/// `t` with `{name}` placeholders filled in.
pub fn tf(text: &str, values: &[(&str, &dyn std::fmt::Display)]) -> String {
    let template = t(text);
    let mut result = String::with_capacity(template.len() + 16);
    let mut rest = template.as_str();
    // One pass, so a value that itself contains braces is never expanded.
    while let Some(open) = rest.find('{') {
        result.push_str(&rest[..open]);
        rest = &rest[open..];
        let found = rest.find('}').and_then(|close| {
            values.iter().find(|(name, _)| *name == &rest[1..close]).map(|(_, value)| (close, value))
        });
        match found {
            Some((close, value)) => {
                result.push_str(&value.to_string());
                rest = &rest[close + 1..];
            }
            None => {
                result.push('{');
                rest = &rest[1..];
            }
        }
    }
    result.push_str(rest);
    result
}

pub fn count(n: usize, one: &str, many: &str) -> String {
    tf(if n == 1 { one } else { many }, &[("n", &n)])
}

/// A tunnel mode as part of a session's state line.
pub fn mode_text(mode: &str) -> String {
    if mode == "off" { t("traffic off") } else { t(mode) }
}

/// Messages from the controller and the helpers: whole sentences are looked up one by one.
pub fn tr(message: &str) -> String {
    if !spanish() || message.is_empty() {
        return message.to_owned();
    }
    let mut message = message.to_owned();
    for (pattern, text) in MESSAGES.iter() {
        if let std::borrow::Cow::Owned(changed) = pattern.replace(&message, *text) {
            message = changed;
        }
    }
    sentences(&message).into_iter().map(t).collect::<Vec<_>>().join(" ")
}

/// Splits after each full stop that is followed by white space.
fn sentences(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut start = 0;
    for (index, _) in text.match_indices('.') {
        let rest = &text[index + 1..];
        let blank = rest.len() - rest.trim_start().len();
        if blank > 0 && index >= start {
            found.push(&text[start..=index]);
            start = index + 1 + blank;
        }
    }
    found.push(&text[start..]);
    found
}

/// Tests share the process-wide language: they take turns.
#[cfg(test)]
pub fn with_language<T>(language: &str, test: impl FnOnce() -> T) -> T {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN.lock().unwrap_or_else(|error| error.into_inner());
    SPANISH.store(language == "es", Ordering::Relaxed);
    let result = test();
    SPANISH.store(false, Ordering::Relaxed);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_saved_language_wins_then_the_installer_then_the_system() {
        assert_eq!(resolve("es", Some("en"), "en-US"), "es");
        assert_eq!(resolve("", Some("es"), "en-US"), "es");
        assert_eq!(resolve("", None, "es-ES"), "es");
        assert_eq!(resolve("", None, "de-DE"), "en");
    }

    #[test]
    fn placeholders_are_filled_once() {
        with_language("en", || {
            assert_eq!(tf("Remove {name} and {other}", &[("name", &"{name}")]), "Remove {name} and {other}");
            assert_eq!(count(1, "{n} range", "{n} ranges"), "1 range");
            assert_eq!(count(3, "{n} range", "{n} ranges"), "3 ranges");
        });
    }

    #[test]
    fn helper_messages_are_translated_sentence_by_sentence() {
        with_language("es", || {
            assert_eq!(tr("Traffic is off. The VPN stays connected."), "El tráfico está desactivado. La VPN sigue conectada.");
            assert_eq!(tr("Native Windows: 4 ranges through the VPN."), "Windows nativo: 4 rangos por la VPN.");
            assert_eq!(tr("Could not resolve intranet.corp.example."), "No se pudo resolver intranet.corp.example.");
            assert_eq!(tr("Something new. Disconnected."), "Something new. Desconectada.");
        });
    }

    #[test]
    fn every_pattern_compiles_and_no_entry_repeats() {
        assert_eq!(MESSAGES.len(), PATTERNS.len());
        assert_eq!(DICTIONARY.len(), WORDS.len());
        for (english, spanish) in WORDS {
            for name in english.split('{').skip(1).filter_map(|part| part.split_once('}')) {
                assert!(spanish.contains(&format!("{{{}}}", name.0)), "{english}");
            }
        }
    }
}
