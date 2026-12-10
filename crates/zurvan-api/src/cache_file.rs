use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use zurvan_common::{Result, ZurvanError};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheFileData {
    #[serde(default)]
    pub selected: BTreeMap<String, String>,
    #[serde(default)]
    pub fakeip: BTreeMap<String, String>,
    #[serde(default)]
    pub rdrc: BTreeMap<String, u64>,
    #[serde(default)]
    pub clash_mode: Option<String>,
    #[serde(default)]
    pub ruleset_etags: BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct CacheFile {
    path: PathBuf,
    data: RwLock<CacheFileData>,
}

impl CacheFile {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let data = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            CacheFileData::default()
        };
        Ok(Self {
            path,
            data: RwLock::new(data),
        })
    }

    pub fn set_selected(&self, group: &str, outbound: &str) {
        if let Ok(mut g) = self.data.write() {
            g.selected.insert(group.to_owned(), outbound.to_owned());
        }
    }

    pub fn get_selected(&self, group: &str) -> Option<String> {
        self.data.read().ok()?.selected.get(group).cloned()
    }

    pub fn all_selected(&self) -> Vec<(String, String)> {
        self.data
            .read()
            .ok()
            .map(|g| {
                g.selected
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn set_fakeip(&self, ip: &str, domain: &str) {
        if let Ok(mut g) = self.data.write() {
            g.fakeip.insert(ip.to_owned(), domain.to_owned());
        }
    }

    pub fn get_fakeip(&self, ip: &str) -> Option<String> {
        self.data.read().ok()?.fakeip.get(ip).cloned()
    }

    pub fn set_rdrc(&self, key: &str, expires_unix: u64) {
        if let Ok(mut g) = self.data.write() {
            g.rdrc.insert(key.to_owned(), expires_unix);
        }
    }

    pub fn set_ruleset_etag(&self, tag: &str, etag: &str) {
        if let Ok(mut g) = self.data.write() {
            g.ruleset_etags.insert(tag.to_owned(), etag.to_owned());
        }
    }

    pub fn save(&self) -> Result<()> {
        let snapshot = self
            .data
            .read()
            .map_err(|_| ZurvanError::Other("cache_file lock poisoned".into()))?
            .clone();
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| ZurvanError::Protocol(format!("cache_file encode: {e}")))?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}
