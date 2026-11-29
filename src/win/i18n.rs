//! The language of texts made in Rust (the tray menu, reasons in the log, errors). English by
//! default; Hebrew when the user chose it in Settings (pref `lang`). The engine reads the setting;
//! the tray learns it from the engine's state. Screens translate themselves (ui/app.js, tx()).

use std::sync::atomic::{AtomicBool, Ordering};

static HEBREW: AtomicBool = AtomicBool::new(false);

/// Sets the language from a pref value ("he" or anything else for English). Returns true if it
/// changed.
pub fn set(lang: &str) -> bool {
    let he = lang == "he";
    HEBREW.swap(he, Ordering::Relaxed) != he
}

pub fn is_hebrew() -> bool {
    HEBREW.load(Ordering::Relaxed)
}

/// The text in the current language.
pub fn tx<'a>(en: &'a str, he: &'a str) -> &'a str {
    if is_hebrew() { he } else { en }
}

/// A page's <html> start tag for the current language.
pub fn html_tag() -> &'static str {
    if is_hebrew() { r#"<html lang="he" dir="rtl">"# } else { r#"<html lang="en" dir="ltr">"# }
}

/// The text in the current language, with `{name}` filled from `vars` (each language keeps its
/// own word order).
pub fn tf(en: &str, he: &str, vars: &[(&str, &str)]) -> String {
    let mut s = tx(en, he).to_string();
    for (k, v) in vars {
        s = s.replace(&format!("{{{k}}}"), v);
    }
    s
}
