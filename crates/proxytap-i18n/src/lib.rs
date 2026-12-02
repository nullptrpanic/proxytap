use core::cmp::Ordering;
use core::fmt::{self, Display};

use serde::{Deserialize, Serialize};

mod generated {
    include!(concat!(env!("OUT_DIR"), "/catalog.rs"));
}

pub use generated::{ALL_KEYS, KEY_COUNT, LOCALE_COUNT};

/// Application UI language.
///
/// Serializes as `"zh"` / `"en"` for backwards compatibility with existing `config.json` files,
/// while also accepting standard BCP-47 locale tags (`zh-CN`, `en-US`) when deserializing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppLanguage {
    #[default]
    #[serde(alias = "zh-CN", alias = "zh_CN", alias = "zh-cn")]
    Zh,
    #[serde(alias = "en-US", alias = "en_US", alias = "en-us")]
    En,
}

impl AppLanguage {
    /// All supported languages in display order.
    pub const ALL: &'static [Self] = &[Self::Zh, Self::En];

    /// BCP-47 / Starling locale code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Zh => "zh-CN",
            Self::En => "en-US",
        }
    }

    /// Native display name for language selectors (independent of current UI language).
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::Zh => "简体中文",
            Self::En => "English",
        }
    }

    /// Parse a short (`"zh"`, `"en"`) or BCP-47 (`"zh-CN"`, `"en-US"`) locale code.
    pub fn from_code(code: &str) -> Option<Self> {
        let normalized = code.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "zh" | "zh-cn" | "zh_cn" | "zh-hans" => Some(Self::Zh),
            "en" | "en-us" | "en_us" => Some(Self::En),
            _ => None,
        }
    }

    #[inline]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Zh => 0,
            Self::En => 1,
        }
    }
}

/// Compile-time validated Starling translation key handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key(u16);

impl Key {
    /// Returns the canonical dot-separated Starling key string.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        generated::ALL_KEYS[self.0 as usize]
    }
}

const fn cmp_str(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < len {
        if a[i] < b[i] {
            return Ordering::Less;
        }
        if a[i] > b[i] {
            return Ordering::Greater;
        }
        i += 1;
    }
    if a.len() < b.len() {
        Ordering::Less
    } else if a.len() > b.len() {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

const fn str_eq(a: &str, b: &str) -> bool {
    matches!(cmp_str(a, b), Ordering::Equal)
}

#[doc(hidden)]
pub const fn try_resolve_key(key: &str) -> Option<Key> {
    let mut lo = 0usize;
    let mut hi = generated::ALL_KEYS.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match cmp_str(key, generated::ALL_KEYS[mid]) {
            Ordering::Equal => return Some(Key(mid as u16)),
            Ordering::Less => hi = mid,
            Ordering::Greater => lo = mid + 1,
        }
    }
    None
}

/// Resolves a Starling key at compile time; panics during const evaluation if the key is missing.
#[doc(hidden)]
pub const fn resolve_key(key: &str) -> Key {
    match try_resolve_key(key) {
        Some(k) => k,
        None => panic!("proxytap-i18n: unknown Starling key (missing from locales/*.json)"),
    }
}

/// Verifies at compile time that a key used with `t!()` / `key!()` declares no placeholders.
#[doc(hidden)]
pub const fn assert_no_placeholders(key: Key) {
    if !generated::PLACEHOLDERS[key.0 as usize].is_empty() {
        panic!("proxytap-i18n: key declares placeholders; use tf!() instead of t!()");
    }
}

/// Verifies at compile time that `tf!()` passed the exact placeholder set declared by the key.
#[doc(hidden)]
pub const fn assert_placeholders(key: Key, provided: &[&str]) {
    let expected = generated::PLACEHOLDERS[key.0 as usize];

    let mut i = 0;
    while i < provided.len() {
        let mut j = i + 1;
        while j < provided.len() {
            if str_eq(provided[i], provided[j]) {
                panic!("proxytap-i18n: duplicate placeholder argument in tf!()");
            }
            j += 1;
        }
        i += 1;
    }

    if provided.len() != expected.len() {
        panic!("proxytap-i18n: placeholder count mismatch in tf!()");
    }

    let mut e = 0;
    while e < expected.len() {
        let mut found = false;
        let mut p = 0;
        while p < provided.len() {
            if str_eq(expected[e], provided[p]) {
                found = true;
                break;
            }
            p += 1;
        }
        if !found {
            panic!("proxytap-i18n: missing or unknown placeholder name in tf!()");
        }
        e += 1;
    }
}

/// Looks up a compile-time validated key in O(1) with zero allocation.
#[inline]
pub fn lookup(lang: AppLanguage, key: Key) -> &'static str {
    generated::TRANSLATIONS[lang.index()][key.0 as usize]
}

/// Alias for [`lookup`] when holding a [`Key`] value (e.g. from `key!("...")`).
#[inline]
pub fn t_key(lang: AppLanguage, key: Key) -> &'static str {
    lookup(lang, key)
}

/// Dynamic lookup by Starling key string (useful for tests or external tooling).
pub fn lookup_str(lang: AppLanguage, key: &str) -> Option<&'static str> {
    try_resolve_key(key).map(|k| lookup(lang, k))
}

/// Formats a parameterized translation in a single left-to-right pass so substituted values
/// containing `{other}` are never re-interpolated.
#[doc(hidden)]
pub fn format_key(lang: AppLanguage, key: Key, args: &[(&str, &dyn Display)]) -> String {
    render_template(lookup(lang, key), args)
}

/// Renders a Starling template string (`{name}`, escaped `{{` / `}}`) in a single pass.
pub fn render_template(template: &str, args: &[(&str, &dyn Display)]) -> String {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len() + args.len() * 8);
    let mut i = 0;
    let mut literal_start = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                out.push_str(&template[literal_start..i]);
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    out.push('{');
                    i += 2;
                    literal_start = i;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    end += 1;
                }
                if end < bytes.len() {
                    let name = &template[start..end];
                    if let Some((_, value)) = args.iter().find(|(k, _)| *k == name) {
                        let _ = fmt::write(&mut out, format_args!("{value}"));
                    } else {
                        out.push_str(&template[i..=end]);
                    }
                    i = end + 1;
                    literal_start = i;
                } else {
                    out.push_str(&template[i..]);
                    return out;
                }
            }
            b'}' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    out.push_str(&template[literal_start..i]);
                    out.push('}');
                    i += 2;
                    literal_start = i;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    if literal_start < template.len() {
        out.push_str(&template[literal_start..]);
    }
    out
}

/// Compile-time validated static Starling translation lookup (`&'static str`).
///
/// Fails to compile if the key does not exist in `locales/*.json` or declares placeholders.
#[macro_export]
macro_rules! t {
    ($lang:expr, $key:literal) => {{
        const __PROXYTAP_I18N_KEY: $crate::Key = $crate::resolve_key($key);
        const _: () = $crate::assert_no_placeholders(__PROXYTAP_I18N_KEY);
        $crate::lookup($lang, __PROXYTAP_I18N_KEY)
    }};
}

/// Compile-time validated parameterized Starling translation (`String`).
///
/// Fails to compile if the key does not exist or the named arguments do not exactly match
/// the `{placeholder}` variables declared by the key.
#[macro_export]
macro_rules! tf {
    ($lang:expr, $key:literal, $($name:ident = $val:expr),+ $(,)?) => {{
        const __PROXYTAP_I18N_KEY: $crate::Key = $crate::resolve_key($key);
        const _: () = $crate::assert_placeholders(__PROXYTAP_I18N_KEY, &[$(stringify!($name)),+]);
        $crate::format_key(
            $lang,
            __PROXYTAP_I18N_KEY,
            &[$((stringify!($name), &$val as &dyn ::core::fmt::Display)),+],
        )
    }};
}

/// Compile-time validated [`Key`] handle (zero placeholders) for static tables and structs.
#[macro_export]
macro_rules! key {
    ($key:literal) => {{
        const __PROXYTAP_I18N_KEY: $crate::Key = $crate::resolve_key($key);
        const _: () = $crate::assert_no_placeholders(__PROXYTAP_I18N_KEY);
        __PROXYTAP_I18N_KEY
    }};
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    use super::*;

    #[test]
    fn app_language_serde_keeps_config_backwards_compatible() {
        assert_eq!(serde_json::to_string(&AppLanguage::Zh).unwrap(), "\"zh\"");
        assert_eq!(serde_json::to_string(&AppLanguage::En).unwrap(), "\"en\"");

        assert_eq!(
            serde_json::from_str::<AppLanguage>("\"zh\"").unwrap(),
            AppLanguage::Zh
        );
        assert_eq!(
            serde_json::from_str::<AppLanguage>("\"zh-CN\"").unwrap(),
            AppLanguage::Zh
        );
        assert_eq!(
            serde_json::from_str::<AppLanguage>("\"en\"").unwrap(),
            AppLanguage::En
        );
        assert_eq!(
            serde_json::from_str::<AppLanguage>("\"en-US\"").unwrap(),
            AppLanguage::En
        );
    }

    #[test]
    fn app_language_metadata_roundtrips() {
        for &lang in AppLanguage::ALL {
            assert_eq!(AppLanguage::from_code(lang.code()), Some(lang));
            assert!(!lang.native_name().is_empty());
        }
        assert_eq!(AppLanguage::from_code("zh"), Some(AppLanguage::Zh));
        assert_eq!(AppLanguage::from_code("en"), Some(AppLanguage::En));
        assert_eq!(AppLanguage::from_code("fr-FR"), None);
    }

    #[test]
    fn render_template_handles_escaping_repetition_and_blocks_second_order_injection() {
        let injected = "{second}";
        let second = "SAFE";
        let rendered = render_template(
            "first={first}, repeat={first}, second={second}, braces={{ok}}",
            &[("first", &injected), ("second", &second)],
        );
        assert_eq!(
            rendered,
            "first={second}, repeat={second}, second=SAFE, braces={ok}"
        );
    }

    #[test]
    fn all_keys_resolve_in_every_locale() {
        assert_eq!(ALL_KEYS.len(), KEY_COUNT);
        for &key_str in ALL_KEYS {
            let key = try_resolve_key(key_str).expect("key must resolve");
            assert_eq!(key.as_str(), key_str);
            for &lang in AppLanguage::ALL {
                let text = lookup(lang, key);
                assert!(!text.is_empty(), "empty text for {key_str} in {:?}", lang);
                assert_eq!(lookup_str(lang, key_str), Some(text));
            }
        }
    }

    #[test]
    fn locale_json_files_are_sorted_alphabetically() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        for rel in ["locales/zh-CN.json", "locales/en-US.json"] {
            let raw = fs::read_to_string(manifest_dir.join(rel)).expect("read locale json");
            let mut keys = Vec::new();
            for line in raw.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix('"')
                    && let Some(end) = rest.find("\":")
                {
                    keys.push(rest[..end].to_string());
                }
            }
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted, "{rel} keys must be sorted alphabetically");
        }
    }

    #[test]
    fn english_catalog_contains_no_cjk_characters() {
        for &key_str in ALL_KEYS {
            let text = lookup_str(AppLanguage::En, key_str).unwrap();
            let has_cjk = text.chars().any(|c| {
                ('\u{4E00}'..='\u{9FFF}').contains(&c)
                    || ('\u{3400}'..='\u{4DBF}').contains(&c)
                    || ('\u{3000}'..='\u{303F}').contains(&c)
                    || ('\u{FF00}'..='\u{FFEF}').contains(&c)
            });
            assert!(
                !has_cjk,
                "en-US translation for '{key_str}' contains CJK/fullwidth characters: {text:?}"
            );
        }
    }

    #[test]
    fn every_starling_key_is_referenced_in_workspace() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(crates_dir) = manifest_dir.parent() else {
            return;
        };
        if !crates_dir.is_dir() {
            return;
        }

        let mut source_corpus = String::new();
        collect_rs_sources(crates_dir, manifest_dir, &mut source_corpus);

        let mut unused = BTreeSet::new();
        for &key_str in ALL_KEYS {
            let quoted = format!("\"{key_str}\"");
            if !source_corpus.contains(&quoted) {
                unused.insert(key_str);
            }
        }

        assert!(
            unused.is_empty(),
            "unused Starling keys in locales/*.json ({}): {:?}",
            unused.len(),
            unused
        );
    }

    fn collect_rs_sources(dir: &Path, skip_dir: &Path, out: &mut String) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path == skip_dir {
                continue;
            }
            if path.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                    continue;
                }
                collect_rs_sources(&path, skip_dir, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Ok(content) = fs::read_to_string(&path)
            {
                out.push_str(&content);
                out.push('\n');
            }
        }
    }
}
