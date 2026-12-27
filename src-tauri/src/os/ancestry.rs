//! Browser-ancestry check for `shush-host.exe` (issues #159, #260).
//!
//! The pair key lives in the browser profile on disk, so malware running as
//! the user could start the host itself. The host therefore refuses to relay
//! unless it was started by a browser: its parent is `chrome.exe`,
//! `msedge.exe` or `firefox.exe`, or the Windows `cmd.exe` whose parent is one
//! of those (Chromium starts native hosts through `cmd.exe`). Brave, Vivaldi
//! and Opera read Chrome's host registration too, so they are allowed as well.
//! The browser's executable must also carry a valid Authenticode signature
//! from that browser's publisher, so a program merely renamed to `chrome.exe`
//! is refused. Parent-PID spoofing still beats this (and so would another
//! program signed by the same publisher and renamed), so it filters commodity
//! tooling and is not a boundary.
//!
//! The signature is checked without network access (no revocation lookup,
//! cached URL retrieval only): shush makes no connections the user did not ask
//! for.

use std::path::{Path, PathBuf};

/// Each allowed browser image and the organisations (the `O=` of the signing
/// certificate) that may have signed it.
const BROWSERS: [(&str, &[&str]); 6] = [
    ("chrome.exe", &["Google LLC"]),
    ("msedge.exe", &["Microsoft Corporation"]),
    ("firefox.exe", &["Mozilla Corporation"]),
    ("brave.exe", &["Brave Software, Inc."]),
    ("vivaldi.exe", &["Vivaldi Technologies AS"]),
    ("opera.exe", &["Opera Norway AS", "Opera Software AS"]),
];

fn publishers(name: &str) -> Option<&'static [&'static str]> {
    BROWSERS
        .iter()
        .find(|(b, _)| name.eq_ignore_ascii_case(b))
        .map(|(_, p)| *p)
}

fn is_browser(name: &str) -> bool {
    publishers(name).is_some()
}

/// Whether a host whose parent process is `parent` (and that parent's parent
/// is `grandparent`) was started by a browser.
pub fn chain_allowed(parent: &str, grandparent: Option<&str>) -> bool {
    is_browser(parent)
        || (parent.eq_ignore_ascii_case("cmd.exe") && grandparent.is_some_and(is_browser))
}

/// A process in the chain: image file name and, if it could be read, full path.
struct Image {
    name: String,
    path: Option<PathBuf>,
}

/// [`chain_allowed`] plus the checks on the files behind the names: the browser
/// image is signed by its publisher, and a `cmd.exe` in between is Windows's.
/// `signer` returns the organisation of a file's verified signature.
fn check_chain(
    parent: &Image,
    grandparent: Option<&Image>,
    signer: impl Fn(&Path) -> Result<String, String>,
    is_system_cmd: impl Fn(&Path) -> bool,
) -> Result<(), String> {
    if !chain_allowed(&parent.name, grandparent.map(|g| g.name.as_str())) {
        return Err(format!(
            "not started by a browser (parent is {})",
            parent.name
        ));
    }
    let browser = match grandparent {
        Some(g) if !is_browser(&parent.name) => {
            if !parent.path.as_deref().is_some_and(&is_system_cmd) {
                return Err("the cmd.exe that started the host is not Windows's".into());
            }
            g
        }
        _ => parent,
    };
    let allowed = publishers(&browser.name).unwrap_or_default();
    let path = browser
        .path
        .as_deref()
        .ok_or_else(|| format!("cannot find the file of {}", browser.name))?;
    let organisation =
        signer(path).map_err(|e| format!("{} is not verifiably signed: {e}", browser.name))?;
    if allowed.contains(&organisation.as_str()) {
        Ok(())
    } else {
        Err(format!(
            "{} is signed by {organisation}, not by its browser's publisher",
            browser.name
        ))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 FFI; every block carries a SAFETY comment.
mod imp {
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::{
        szOID_ORGANIZATION_NAME, CertGetNameStringW, CERT_CONTEXT, CERT_NAME_ATTR_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    /// `(pid, parent pid, exe file name)` of every running process.
    fn snapshot() -> io::Result<Vec<(u32, u32, String)>> {
        // SAFETY: plain snapshot call; the handle is closed below.
        let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::new();
        // SAFETY: zeroed PROCESSENTRY32W with dwSize set is the documented input.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: `h` is a live snapshot and `e` a valid entry.
        let mut more = unsafe { Process32FirstW(h, &mut e) } != 0;
        while more {
            let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
            out.push((
                e.th32ProcessID,
                e.th32ParentProcessID,
                String::from_utf16_lossy(&e.szExeFile[..len]),
            ));
            // SAFETY: as above.
            more = unsafe { Process32NextW(h, &mut e) } != 0;
        }
        // SAFETY: `h` came from CreateToolhelp32Snapshot.
        unsafe { CloseHandle(h) };
        Ok(out)
    }

    fn image(pid: u32, name: String) -> super::Image {
        let path = crate::os::pipe::process_image(pid).ok();
        super::Image { name, path }
    }

    /// Whether `path` is the Windows command interpreter (either bitness).
    pub(super) fn is_system_cmd(path: &Path) -> bool {
        let mut buf = [0u16; 260];
        // SAFETY: `buf` holds `buf.len()` u16s.
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return false;
        }
        let windows = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]));
        ["System32", "SysWOW64"].iter().any(|dir| {
            let cmd = windows.join(dir).join("cmd.exe");
            path.as_os_str().eq_ignore_ascii_case(cmd.as_os_str())
        })
    }

    /// Verifies the embedded Authenticode signature of `path` and returns the
    /// signer certificate's organisation. No network access.
    pub(super) fn signer_organisation(path: &Path) -> Result<String, String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: plain C structs; zero is a valid value for every field.
        let mut file: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
        file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = wide.as_ptr();
        // SAFETY: as above.
        let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // A null window and no UI: nothing is ever shown.
        // SAFETY: `data`, `file` and `wide` outlive both calls.
        let status = unsafe { WinVerifyTrust(0, &mut action, std::ptr::addr_of_mut!(data).cast()) };
        let result = if status == 0 {
            // SAFETY: `hWVTStateData` is the live state of the verify above.
            unsafe { organisation(&data) }.ok_or_else(|| "no signer name".to_string())
        } else {
            Err(format!("WinVerifyTrust failed (0x{:08x})", status as u32))
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: releases the state allocated by the verify call.
        unsafe { WinVerifyTrust(0, &mut action, std::ptr::addr_of_mut!(data).cast()) };
        result
    }

    /// The leaf signing certificate's `O=`. `data` must hold a successful,
    /// not yet closed verification.
    unsafe fn organisation(data: &WINTRUST_DATA) -> Option<String> {
        // SAFETY (whole body): the returned pointers are owned by the state
        // data, which the caller keeps open; each is checked before use.
        unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if prov.is_null() {
                return None;
            }
            let signer = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
            if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
                return None;
            }
            let cert: *const CERT_CONTEXT = (*(*signer).pasCertChain).pCert;
            if cert.is_null() {
                return None;
            }
            let mut buf = [0u16; 256];
            // The length includes the NUL; 1 means the attribute is absent.
            let n = CertGetNameStringW(
                cert,
                CERT_NAME_ATTR_TYPE,
                0,
                szOID_ORGANIZATION_NAME.cast(),
                buf.as_mut_ptr(),
                buf.len() as u32,
            ) as usize;
            (n > 1).then(|| String::from_utf16_lossy(&buf[..n - 1]))
        }
    }

    /// This process's parent and grandparent.
    pub fn parents() -> io::Result<(super::Image, Option<super::Image>)> {
        let procs = snapshot()?;
        // SAFETY: no arguments.
        let me = unsafe { GetCurrentProcessId() };
        let find = |pid: u32| procs.iter().find(|p| p.0 == pid);
        let parent = find(me)
            .and_then(|p| find(p.1))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no parent process"))?;
        let grand = find(parent.1).map(|g| image(g.0, g.2.clone()));
        Ok((image(parent.0, parent.2.clone()), grand))
    }
}

/// Fails unless this process was started by a genuine, signed browser. Debug builds honour
/// `SHUSH_HOST_SKIP_ANCESTRY` so the e2e probes can start the host from
/// Node; release builds ignore it.
#[cfg(windows)]
pub fn require_browser_parent() -> Result<(), String> {
    if cfg!(debug_assertions) && std::env::var_os("SHUSH_HOST_SKIP_ANCESTRY").is_some() {
        return Ok(());
    }
    let (parent, grand) = imp::parents().map_err(|e| format!("cannot identify the parent: {e}"))?;
    check_chain(
        &parent,
        grand.as_ref(),
        imp::signer_organisation,
        imp::is_system_cmd,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browsers_and_cmd_under_a_browser_are_allowed() {
        assert!(chain_allowed("chrome.exe", None));
        assert!(chain_allowed("MSEdge.EXE", Some("explorer.exe")));
        assert!(chain_allowed("firefox.exe", None));
        assert!(chain_allowed("cmd.exe", Some("chrome.exe")));
        assert!(chain_allowed("CMD.EXE", Some("msedge.exe")));
        assert!(chain_allowed("cmd.exe", Some("brave.exe")));
    }

    #[test]
    fn arbitrary_parents_are_refused() {
        assert!(!chain_allowed("node.exe", Some("chrome.exe")));
        assert!(!chain_allowed("powershell.exe", None));
        assert!(!chain_allowed("cmd.exe", None));
        assert!(!chain_allowed("cmd.exe", Some("explorer.exe")));
        assert!(!chain_allowed("chrome.exe.evil.exe", None));
        assert!(!chain_allowed("", None));
    }

    #[cfg(windows)]
    #[test]
    fn this_test_process_is_not_browser_started() {
        let (parent, grand) = imp::parents().unwrap();
        assert!(!parent.name.is_empty());
        assert!(parent.path.is_some());
        assert!(!chain_allowed(
            &parent.name,
            grand.as_ref().map(|g| g.name.as_str())
        ));
    }

    fn image(name: &str, path: &str) -> Image {
        Image {
            name: name.into(),
            path: Some(path.into()),
        }
    }

    /// The "signature" of a fake file is its path.
    fn fake_signer(p: &Path) -> Result<String, String> {
        match p.to_str().unwrap() {
            "unsigned" => Err("no signature".into()),
            org => Ok(org.into()),
        }
    }

    fn check(parent: &Image, grand: Option<&Image>) -> Result<(), String> {
        check_chain(parent, grand, fake_signer, |p| p == Path::new("system-cmd"))
    }

    #[test]
    fn a_browser_needs_its_own_publishers_signature() {
        assert!(check(&image("chrome.exe", "Google LLC"), None).is_ok());
        assert!(check(&image("MSEDGE.EXE", "Microsoft Corporation"), None).is_ok());
        assert!(check(&image("firefox.exe", "Mozilla Corporation"), None).is_ok());
        assert!(check(&image("chrome.exe", "unsigned"), None).is_err());
        // Validly signed, but by somebody else.
        assert!(check(&image("chrome.exe", "Evil Ltd"), None).is_err());
        assert!(check(&image("chrome.exe", "Microsoft Corporation"), None).is_err());
        let unreadable = Image {
            name: "chrome.exe".into(),
            path: None,
        };
        assert!(check(&unreadable, None).is_err());
    }

    #[test]
    fn cmd_in_between_must_be_windows_cmd_under_a_signed_browser() {
        let cmd = image("cmd.exe", "system-cmd");
        let edge = image("msedge.exe", "Microsoft Corporation");
        assert!(check(&cmd, Some(&edge)).is_ok());
        assert!(check(&image("cmd.exe", "Microsoft Corporation"), Some(&edge)).is_err());
        assert!(check(&cmd, Some(&image("msedge.exe", "unsigned"))).is_err());
        assert!(check(&cmd, None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn real_files_are_verified() {
        let own = std::env::current_exe().unwrap();
        assert!(imp::signer_organisation(&own).is_err());
        let cmd = std::path::PathBuf::from(std::env::var_os("ComSpec").unwrap());
        assert!(imp::is_system_cmd(&cmd));
        assert!(!imp::is_system_cmd(&own));
        // Edge ships with Windows; skip quietly where it was removed.
        let edge = Path::new(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        if edge.exists() {
            assert_eq!(
                imp::signer_organisation(edge).unwrap(),
                "Microsoft Corporation"
            );
        }
    }
}
