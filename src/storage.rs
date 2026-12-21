//! Browser `localStorage` persistence for saved scooter pairing keys and preferences.
//!
//! Uses the same keys (`nbdt.sessions.v1`, `nbdt.prefs.v3`) as the earlier JS build so
//! existing saved sessions keep working without re-pairing.

use std::collections::HashMap;

use crate::crypto::normalize_hex;
use crate::model::{Prefs, SessionRecord};

pub const SESSIONS_KEY: &str = "nbdt.sessions.v1";
pub const PREFS_KEY: &str = "nbdt.prefs.v4";

fn local_storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

pub fn load_prefs() -> Prefs {
    let Some(store) = local_storage() else {
        return Prefs::default();
    };
    let Ok(Some(raw)) = store.get_item(PREFS_KEY) else {
        return Prefs::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_prefs(prefs: &Prefs) {
    let Some(store) = local_storage() else {
        return;
    };
    if let Ok(json) = serde_json::to_string(prefs) {
        let _ = store.set_item(PREFS_KEY, &json);
    }
}

fn load_map() -> HashMap<String, SessionRecord> {
    let Some(store) = local_storage() else {
        return HashMap::new();
    };
    let Ok(Some(raw)) = store.get_item(SESSIONS_KEY) else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_map(map: &HashMap<String, SessionRecord>) {
    let Some(store) = local_storage() else {
        return;
    };
    if let Ok(json) = serde_json::to_string(map) {
        let _ = store.set_item(SESSIONS_KEY, &json);
    }
}

pub fn load_session(bt_name: &str) -> Option<SessionRecord> {
    load_map().remove(bt_name)
}

pub fn list_sessions() -> Vec<SessionRecord> {
    let mut items: Vec<SessionRecord> = load_map().into_values().collect();
    items.sort_by(|a, b| b.updated_at.unwrap_or(0).cmp(&a.updated_at.unwrap_or(0)));
    items
}

pub fn save_session(mut rec: SessionRecord) {
    if rec.bt_name.is_empty() {
        return;
    }
    let mut map = load_map();
    if let Some(existing) = map.get(&rec.bt_name) {
        if rec.password_hex.is_none() {
            rec.password_hex = existing.password_hex.clone();
        }
        if rec.sn.is_none() {
            rec.sn = existing.sn.clone();
        }
        if rec.model.is_none() {
            rec.model = existing.model.clone();
        }
        if rec.region.is_none() {
            rec.region = existing.region.clone();
        }
        if rec.sn_prefix.is_none() {
            rec.sn_prefix = existing.sn_prefix.clone();
        }
    }
    if let Some(hex) = rec.password_hex.as_mut() {
        *hex = normalize_hex(hex);
    }
    rec.updated_at = Some(js_sys::Date::now() as u64);
    map.insert(rec.bt_name.clone(), rec);
    save_map(&map);
}

pub fn delete_session(bt_name: &str) {
    let mut map = load_map();
    if map.remove(bt_name).is_some() {
        save_map(&map);
    }
}

pub fn clear_all_sessions() {
    if let Some(store) = local_storage() {
        let _ = store.remove_item(SESSIONS_KEY);
    }
}
