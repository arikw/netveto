//! What can be learned about a program file: who signed it (checked on this computer), its
//! fingerprint (SHA-256), and, only when the user asks, what VirusTotal knows of it.
//!
//! Signatures: a program is signed either inside the file (most programs) or through a
//! Windows catalog (Windows' own files). Revocation is not checked online: nothing leaves the
//! computer for this.

use std::collections::HashMap;
use std::sync::Mutex;

use windows::core::{w, GUID, HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::CertGetNameStringW;
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, OPEN_EXISTING,
};

#[derive(Clone, Debug, serde::Serialize)]
pub struct Info {
    /// "signed", "unsigned", "invalid" (a signature that does not hold), or "missing" (no file).
    pub signature: &'static str,
    /// "file" or "catalog" (signed through Windows' catalogs).
    pub signed_by: Option<&'static str>,
    pub signer: Option<String>,
    /// For "invalid": the Windows error code.
    pub problem: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

static CACHE: Mutex<Option<HashMap<String, (u64, u64, Info)>>> = Mutex::new(None);

/// What we know about the program at `path` (cached until the file changes).
pub fn info(path: &str) -> Info {
    let meta = std::fs::metadata(path).ok();
    let Some(meta) = meta.filter(|m| m.is_file()) else {
        return Info { signature: "missing", signed_by: None, signer: None, problem: None, sha256: None, size: None };
    };
    let size = meta.len();
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
    let key = path.to_lowercase();
    if let Some((s, m, i)) = CACHE.lock().ok().and_then(|c| c.as_ref().and_then(|c| c.get(&key).cloned())) {
        if s == size && m == mtime {
            return i;
        }
    }
    let (signature, signed_by, signer, problem) = match verify_file(path) {
        Verdict::Signed(name) => ("signed", Some("file"), name, None),
        Verdict::Invalid(code, name) => ("invalid", Some("file"), name, Some(format!("0x{code:08x}"))),
        Verdict::NoSignature => match verify_catalog(path) {
            Verdict::Signed(name) => ("signed", Some("catalog"), name, None),
            Verdict::Invalid(code, name) => ("invalid", Some("catalog"), name, Some(format!("0x{code:08x}"))),
            Verdict::NoSignature => ("unsigned", None, None, None),
        },
    };
    let sha256 = crate::sha256::of_file(std::path::Path::new(path)).ok();
    let i = Info { signature, signed_by, signer, problem, sha256, size: Some(size) };
    if let Ok(mut c) = CACHE.lock() {
        c.get_or_insert_with(Default::default).insert(key, (size, mtime, i.clone()));
    }
    i
}

enum Verdict {
    Signed(Option<String>),
    Invalid(u32, Option<String>),
    NoSignature,
}

const TRUST_E_NOSIGNATURE: u32 = 0x800B0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B0001;

/// Runs WinVerifyTrust on prepared data and reads the signer's name before closing.
unsafe fn run(data: &mut WINTRUST_DATA) -> Verdict {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let r = WinVerifyTrust(windows::Win32::Foundation::HWND(-1isize as *mut _), &mut action, data as *mut _ as *mut _) as u32;
    let name = signer_name(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = WinVerifyTrust(windows::Win32::Foundation::HWND(-1isize as *mut _), &mut action, data as *mut _ as *mut _);
    match r {
        0 => Verdict::Signed(name),
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Verdict::NoSignature,
        code => Verdict::Invalid(code, name),
    }
}

unsafe fn signer_name(state: HANDLE) -> Option<String> {
    if state.is_invalid() || state.0.is_null() {
        return None;
    }
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return None;
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
    if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
        return None;
    }
    let cert = (*(*sgnr).pasCertChain).pCert;
    if cert.is_null() {
        return None;
    }
    const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;
    let mut buf = [0u16; 256];
    let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
    if n <= 1 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..(n as usize - 1)]))
}

fn base_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        // No network: no revocation lists, no fetching of missing certificates.
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

fn verify_file(path: &str) -> Verdict {
    let wpath = HSTRING::from(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wpath.as_ptr()),
        ..Default::default()
    };
    let mut data = base_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file;
    unsafe { run(&mut data) }
}

fn verify_catalog(path: &str) -> Verdict {
    unsafe {
        let wpath = HSTRING::from(path);
        let Ok(file) = CreateFileW(
            &wpath,
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        ) else {
            return Verdict::NoSignature;
        };
        let mut result = Verdict::NoSignature;
        // Newer catalogs list SHA-256 hashes, older ones SHA-1.
        for alg in [w!("SHA256"), w!("SHA1")] {
            let mut admin = 0isize;
            if CryptCATAdminAcquireContext2(&mut admin, None, alg, None, None).is_err() {
                continue;
            }
            let mut len = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut len, None, None);
            let mut hash = vec![0u8; len as usize];
            if len == 0 || CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut len, Some(hash.as_mut_ptr()), None).is_err() {
                let _ = CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
            if cat != 0 {
                let mut ci = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                if CryptCATCatalogInfoFromContext(cat, &mut ci, 0).is_ok() {
                    let tag = HSTRING::from(hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
                    let mut info = WINTRUST_CATALOG_INFO {
                        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        pcwszCatalogFilePath: PCWSTR(ci.wszCatalogFile.as_ptr()),
                        pcwszMemberTag: PCWSTR(tag.as_ptr()),
                        pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                        hMemberFile: file,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: hash.len() as u32,
                        hCatAdmin: admin,
                        ..Default::default()
                    };
                    let mut data = base_data();
                    data.dwUnionChoice = WTD_CHOICE_CATALOG;
                    data.Anonymous.pCatalog = &mut info;
                    result = run(&mut data);
                }
                let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if !matches!(result, Verdict::NoSignature) {
                break;
            }
        }
        let _ = CloseHandle(file);
        result
    }
}

/// One HTTPS request; returns (status, body). `headers`: "Name: value" lines.
pub fn https(method: &str, host: &str, path: &str, headers: &[String], body: Option<&str>, timeout_ms: i32) -> Result<(u32, String), String> {
    use windows::Win32::Networking::WinHttp::*;
    unsafe {
        let session = WinHttpOpen(w!("NetVeto"), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0);
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let _ = WinHttpSetTimeouts(session, 5000, 5000, 10000, timeout_ms);
        let connect = WinHttpConnect(session, &HSTRING::from(host), INTERNET_DEFAULT_HTTPS_PORT, 0);
        let close = |h: *mut core::ffi::c_void| {
            if !h.is_null() {
                let _ = WinHttpCloseHandle(h);
            }
        };
        if connect.is_null() {
            close(session);
            return Err("cannot connect".into());
        }
        let request = WinHttpOpenRequest(connect, &HSTRING::from(method), &HSTRING::from(path), PCWSTR::null(), PCWSTR::null(), std::ptr::null(), WINHTTP_FLAG_SECURE);
        let result = (|| {
            if request.is_null() {
                return Err("cannot open the request".to_string());
            }
            let head: Vec<u16> = headers.iter().map(|h| format!("{h}\r\n")).collect::<String>().encode_utf16().collect();
            let data = body.unwrap_or("").as_bytes();
            WinHttpSendRequest(
                request,
                if head.is_empty() { None } else { Some(&head) },
                if data.is_empty() { None } else { Some(data.as_ptr() as *const _) },
                data.len() as u32,
                data.len() as u32,
                0,
            )
            .map_err(|e| format!("no answer: {e}"))?;
            WinHttpReceiveResponse(request, std::ptr::null_mut()).map_err(|e| format!("no answer: {e}"))?;
            let mut status = 0u32;
            let mut len = 4u32;
            let mut idx = 0u32;
            let _ = WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, PCWSTR::null(), Some(&mut status as *mut _ as *mut _), &mut len, &mut idx);
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let mut n = 0u32;
                if WinHttpReadData(request, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut n).is_err() || n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n as usize]);
                if out.len() > 4 << 20 {
                    break;
                }
            }
            Ok((status, String::from_utf8_lossy(&out).into_owned()))
        })();
        close(request);
        close(connect);
        close(session);
        result
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---- VirusTotal (with the user's key; only the fingerprint is sent). Answers are kept by
// fingerprint: the same fingerprint is the same file, so asking again is rarely needed.

fn vt_cache_path() -> std::path::PathBuf {
    super::fw::data_dir().join("virustotal-cache.json")
}

pub fn virustotal(path: &str, refresh: bool) -> serde_json::Value {
    let Some(hash) = info(path).sha256 else {
        return serde_json::json!({ "ok": false, "error": super::i18n::tx("Could not read the program file", "לא הצלחתי לקרוא את קובץ התוכנה") });
    };
    let mut cache: serde_json::Map<String, serde_json::Value> =
        std::fs::read_to_string(vt_cache_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if !refresh {
        if let Some(hit) = cache.get(&hash) {
            let mut v = hit.clone();
            v["cached"] = serde_json::json!(true);
            return v;
        }
    }
    let Some(key) = super::settings::get("virustotal") else {
        return serde_json::json!({ "ok": false, "needKey": true, "error": super::i18n::tx("A VirusTotal key is needed (in Settings)", "צריך מפתח של VirusTotal (במסך ההגדרות)") });
    };
    let answer = match https("GET", "www.virustotal.com", &format!("/api/v3/files/{hash}"), &[format!("x-apikey: {key}"), "Accept: application/json".into()], None, 15000) {
        Ok((200, body)) => {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let a = &v["data"]["attributes"];
            let st = &a["last_analysis_stats"];
            let n = |k: &str| st[k].as_u64().unwrap_or(0);
            serde_json::json!({
                "ok": true, "found": true, "sha256": hash, "checkedAt": now(),
                "malicious": n("malicious"), "suspicious": n("suspicious"),
                "engines": n("malicious") + n("suspicious") + n("undetected") + n("harmless"),
                "firstSeen": a["first_submission_date"], "lastAnalysis": a["last_analysis_date"],
                "name": a["meaningful_name"], "label": a["popular_threat_classification"]["suggested_threat_label"],
                "reputation": a["reputation"],
            })
        }
        Ok((404, _)) => serde_json::json!({ "ok": true, "found": false, "sha256": hash, "checkedAt": now() }),
        Ok((401, _)) | Ok((403, _)) => return serde_json::json!({ "ok": false, "needKey": true, "error": super::i18n::tx("VirusTotal refused the key. Check it in Settings.", "VirusTotal דחה את המפתח. בדוק אותו במסך ההגדרות.") }),
        Ok((429, _)) => return serde_json::json!({ "ok": false, "error": super::i18n::tx("The free key's quota is used up (4 a minute, 500 a day). Try again shortly.", "עברת את מכסת הבדיקות של המפתח החינמי (4 בדקה, 500 ביום). נסה שוב עוד מעט.") }),
        Ok((code, _)) => return serde_json::json!({ "ok": false, "error": format!("{} {code}", super::i18n::tx("VirusTotal answered", "VirusTotal ענה")) }),
        Err(e) => return serde_json::json!({ "ok": false, "error": format!("{}: {e}", super::i18n::tx("Could not reach VirusTotal", "לא הצלחתי להגיע ל-VirusTotal")) }),
    };
    cache.insert(hash, answer.clone());
    let _ = std::fs::write(vt_cache_path(), serde_json::to_string(&cache).unwrap_or_default());
    answer
}
