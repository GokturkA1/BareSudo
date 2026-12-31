use std::collections::BTreeMap;

/// A locale-independent, case-insensitive sorted environment dictionary matching
/// Win32's Unicode environment block contract (ordinal sort, no duplicate keys,
/// double-NUL terminated UTF-16 output).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvMap {
    entries: BTreeMap<String, (String, String)>,
}

fn fold_key(name: &str) -> String {
    // Rust's `to_uppercase` is locale-independent (no Turkish `i` -> `İ` bug).
    name.to_uppercase()
}

pub fn is_valid_var_name(name: &str) -> bool {
    !name.is_empty() && name.len() < 32767 && !name.contains('\0') && !name.contains('=')
}

impl EnvMap {
    /// Parses a double-NUL-terminated UTF-16 environment block.
    ///
    /// # Safety
    /// If non-null, `ptr` must point to a valid double-NUL-terminated UTF-16
    /// environment block returned by `CreateEnvironmentBlock`.
    pub unsafe fn from_utf16_block(ptr: *const u16) -> Self {
        let mut map = Self::default();
        if ptr.is_null() {
            return map;
        }
        let mut offset = 0usize;
        loop {
            // SAFETY: Caller guarantees `ptr` is double-NUL terminated.
            let first = unsafe { *ptr.add(offset) };
            if first == 0 {
                break;
            }
            let mut len = 0usize;
            // SAFETY: Reading until the entry's NUL terminator.
            while unsafe { *ptr.add(offset + len) } != 0 {
                len += 1;
            }
            // SAFETY: Valid UTF-16 slice of length `len`.
            let entry = unsafe {
                let slice = std::slice::from_raw_parts(ptr.add(offset), len);
                String::from_utf16_lossy(slice)
            };
            offset += len + 1;

            // Skip DOS per-drive entries like `=C:=...`.
            if entry.starts_with('=') {
                continue;
            }
            if let Some((name, value)) = entry.split_once('=')
                && is_valid_var_name(name)
            {
                map.set(name, value);
            }
        }
        map
    }

    pub fn set(&mut self, name: &str, value: &str) {
        if !is_valid_var_name(name) || value.contains('\0') || value.len() >= 32767 {
            return;
        }
        self.entries
            .insert(fold_key(name), (name.to_string(), value.to_string()));
    }

    pub fn remove(&mut self, name: &str) {
        self.entries.remove(&fold_key(name));
    }

    pub fn apply_profile(&mut self, root: &str) {
        self.apply_profile_inner(root, true);
    }

    /// Sets `USERPROFILE`, `APPDATA`, `HOMEDRIVE`, and `HOMEPATH` without
    /// overriding `LOCALAPPDATA`, `TEMP`, or `TMP` (used by `--AppContainer` so
    /// Windows redirects temp files into the real `Packages\<name>\AC\Temp`).
    pub fn apply_profile_no_local(&mut self, root: &str) {
        self.apply_profile_inner(root, false);
    }

    fn apply_profile_inner(&mut self, root: &str, include_local_and_temp: bool) {
        let trimmed = if root.len() > 3 {
            root.trim_end_matches('\\')
        } else {
            root
        };
        let sep = if trimmed.ends_with('\\') { "" } else { "\\" };
        let appdata = format!("{trimmed}{sep}AppData\\Roaming");

        self.set("USERPROFILE", trimmed);
        self.set("APPDATA", &appdata);
        if include_local_and_temp {
            let localappdata = format!("{trimmed}{sep}AppData\\Local");
            let temp = format!("{localappdata}\\Temp");
            self.set("LOCALAPPDATA", &localappdata);
            self.set("TEMP", &temp);
            self.set("TMP", &temp);
        }

        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            self.set("HOMEDRIVE", &trimmed[..2]);
            let rest = &trimmed[2..];
            self.set("HOMEPATH", if rest.is_empty() { "\\" } else { rest });
        }
    }

    /// Returns a new `EnvMap` keeping only variables whose names match `allowlist`
    /// (locale-independent, case-insensitive).
    pub fn filter_allowlist(&self, allowlist: &[&str]) -> Self {
        let mut out = Self::default();
        for key in allowlist {
            let folded = fold_key(key);
            if let Some((orig_name, val)) = self.entries.get(&folded) {
                out.entries.insert(folded, (orig_name.clone(), val.clone()));
            }
        }
        out
    }

    pub fn apply_overrides(&mut self, overrides: &[(String, String)]) {
        for (name, value) in overrides {
            if value.is_empty() {
                self.remove(name);
            } else {
                self.set(name, value);
            }
        }
    }

    pub fn to_utf16_block(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for (name, value) in self.entries.values() {
            out.extend(name.encode_utf16());
            out.push(b'=' as u16);
            out.extend(value.encode_utf16());
            out.push(0);
        }
        if out.is_empty() {
            out.push(0);
        }
        out.push(0);
        out
    }

    #[cfg(test)]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries.get(&fold_key(name)).map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_overrides_and_serializes_sorted_block() {
        let mut raw: Vec<u16> = Vec::new();
        for s in ["=C:=C:\\", "Path=C:\\Windows", "FOO=old", "DROP=1"] {
            raw.extend(s.encode_utf16());
            raw.push(0);
        }
        raw.push(0);

        // SAFETY: `raw` is a valid double-NUL-terminated UTF-16 block.
        let mut map = unsafe { EnvMap::from_utf16_block(raw.as_ptr()) };
        assert_eq!(map.get("path"), Some("C:\\Windows"));
        assert_eq!(map.get("foo"), Some("old"));
        assert_eq!(map.get("drop"), Some("1"));

        map.apply_overrides(&[
            ("foo".to_string(), "new".to_string()),
            ("DROP".to_string(), String::new()),
            ("BAR".to_string(), "baz".to_string()),
        ]);
        assert_eq!(map.get("FOO"), Some("new"));
        assert_eq!(map.get("DROP"), None);
        assert_eq!(map.get("bar"), Some("baz"));

        let block = map.to_utf16_block();
        let text = String::from_utf16_lossy(&block);
        let parts: Vec<&str> = text.split('\0').filter(|s| !s.is_empty()).collect();
        assert_eq!(parts, vec!["BAR=baz", "foo=new", "Path=C:\\Windows"]);
    }

    #[test]
    fn profile_sets_all_standard_paths() {
        let mut map = EnvMap::default();
        map.apply_profile(r"D:\Box\");
        assert_eq!(map.get("USERPROFILE"), Some(r"D:\Box"));
        assert_eq!(map.get("APPDATA"), Some(r"D:\Box\AppData\Roaming"));
        assert_eq!(map.get("LOCALAPPDATA"), Some(r"D:\Box\AppData\Local"));
        assert_eq!(map.get("TEMP"), Some(r"D:\Box\AppData\Local\Temp"));
        assert_eq!(map.get("TMP"), Some(r"D:\Box\AppData\Local\Temp"));
        assert_eq!(map.get("HOMEDRIVE"), Some("D:"));
        assert_eq!(map.get("HOMEPATH"), Some(r"\Box"));
    }

    #[test]
    fn turkish_dotted_i_folds_deterministically() {
        let mut map = EnvMap::default();
        map.set("i", "val");
        assert_eq!(map.get("I"), Some("val"));
    }

    #[test]
    fn allowlist_and_profile_no_local_behave_correctly() {
        let mut map = EnvMap::default();
        map.set("SystemRoot", r"C:\Windows");
        map.set("Path", r"C:\Windows\System32");
        map.set("API_SECRET", "top-secret");
        map.set("LOCALAPPDATA", r"C:\Users\alice\AppData\Local");
        map.set("TEMP", r"C:\Users\alice\AppData\Local\Temp");

        let mut filtered = map.filter_allowlist(&["SYSTEMROOT", "path", "LOCALAPPDATA", "TEMP"]);
        assert_eq!(filtered.get("SystemRoot"), Some(r"C:\Windows"));
        assert_eq!(filtered.get("Path"), Some(r"C:\Windows\System32"));
        assert_eq!(filtered.get("API_SECRET"), None);

        filtered.apply_profile_no_local(r"D:\AcBox");
        assert_eq!(filtered.get("USERPROFILE"), Some(r"D:\AcBox"));
        assert_eq!(filtered.get("APPDATA"), Some(r"D:\AcBox\AppData\Roaming"));
        assert_eq!(
            filtered.get("LOCALAPPDATA"),
            Some(r"C:\Users\alice\AppData\Local")
        );
        assert_eq!(
            filtered.get("TEMP"),
            Some(r"C:\Users\alice\AppData\Local\Temp")
        );
    }
}
