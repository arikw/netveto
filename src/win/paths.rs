//! The audit events name programs by kernel device path (`\device\harddiskvolume3\...`).
//! This maps them back to drive letters (`C:\...`).

use std::time::{Duration, Instant};

use windows::core::HSTRING;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

const RELOAD_AFTER: Duration = Duration::from_secs(30);

pub struct DevicePaths {
    /// (device path, drive), e.g. (`\Device\HarddiskVolume3`, `C:`).
    map: Vec<(String, String)>,
    loaded: Instant,
}

impl DevicePaths {
    pub fn load() -> Self {
        let mut map = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let mut buf = [0u16; 1024];
            let n = unsafe { QueryDosDeviceW(&HSTRING::from(drive.as_str()), Some(&mut buf)) };
            if n == 0 {
                continue;
            }
            // The result is a list of strings; the first one is the current target.
            let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
            if end > 0 {
                map.push((String::from_utf16_lossy(&buf[..end]), drive));
            }
        }
        Self { map, loaded: Instant::now() }
    }

    pub fn to_dos_path(&mut self, path: &str) -> String {
        if let Some(p) = self.lookup(path) {
            return p;
        }
        // Maybe a drive was plugged in since; reload now and then.
        if self.loaded.elapsed() > RELOAD_AFTER {
            *self = Self::load();
            if let Some(p) = self.lookup(path) {
                return p;
            }
        }
        path.to_string()
    }

    fn lookup(&self, path: &str) -> Option<String> {
        self.map.iter().find_map(|(device, drive)| {
            let head = path.get(..device.len())?;
            let rest = &path[device.len()..];
            (head.eq_ignore_ascii_case(device) && rest.starts_with('\\'))
                .then(|| format!("{drive}{rest}"))
        })
    }
}
