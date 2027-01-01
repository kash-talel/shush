//! Authenticated local pipe between `shush-host.exe` and shush (issue #16).
//!
//! - Name `\\.\pipe\shush-<user SID>`, so each user has their own.
//! - DACL `D:P(A;;GA;;;<user SID>)`: only the current user can connect or
//!   create further instances. Remote clients are rejected.
//! - The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`. If
//!   the name already exists, someone else got there first (squatting):
//!   [`PipeListener::bind`] fails with [`PipeError::NameTaken`] and shush
//!   serves nothing.
//! - The listener holds at least one instance of the name from
//!   [`PipeListener::bind`] until it is dropped, also when accepting fails, so
//!   nobody can take the name in between.
//! - Each side can ask for the peer's process id and executable path
//!   ([`PipeConn::client_image`], [`server_image`]) and refuse a stranger.
//!
//! Framing on top is [`crate::bridge::frame`].

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// Why the pipe could not be served or reached.
#[derive(Debug, thiserror::Error)]
pub enum PipeError {
    /// Another process already owns the pipe name.
    #[error("the shush pipe name is already taken by another program")]
    NameTaken,
    /// The peer is not the expected executable.
    #[error("unexpected peer process: {0}")]
    UnexpectedPeer(PathBuf),
    /// Any other OS error.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Whether `peer` is the executable `expected_name` in the same folder as `own`
/// (case-insensitive, as Windows paths are). `own` may also be matched via its
/// canonical path so junctioned installations work; `peer` is never resolved
/// on disk (TOCTOU, #97).
pub fn is_sibling_exe(peer: &Path, own: &Path, expected_name: &str) -> bool {
    if !peer
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(expected_name))
    {
        return false;
    }
    let (Some(peer_dir), Some(own_dir)) = (peer.parent(), own.parent()) else {
        return false;
    };
    // Only our own path is canonicalized: the peer path is untrusted input and
    // resolving it on disk would let a junction retarget between the check and
    // its use (TOCTOU, #97). The peer is compared lexically.
    let same = |a: &Path, b: &Path| {
        let strip = |p: &Path| -> String {
            let s = p.to_string_lossy();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        };
        strip(a).eq_ignore_ascii_case(&strip(b))
    };
    if same(peer_dir, own_dir) {
        return true;
    }
    own_dir
        .canonicalize()
        .is_ok_and(|own_canon| same(peer_dir, &own_canon))
}

#[cfg(windows)]
pub use imp::*;

#[cfg(windows)]
#[allow(unsafe_code)] // Win32 FFI; every block carries a SAFETY comment.
mod imp {
    use super::*;
    use crate::os::pipe_security::Local;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
        HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const BUFFER: u32 = 64 * 1024;

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
    }

    fn last_error() -> io::Error {
        io::Error::last_os_error()
    }

    /// Closes a raw handle on drop.
    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle was returned valid by the OS and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// String SID of the user running this process, e.g. `S-1-5-21-…`.
    pub fn current_user_sid() -> io::Result<String> {
        let mut token: HANDLE = 0;
        // SAFETY: pseudo-handle for this process; `token` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(last_error());
        }
        let token = Owned(token);
        let mut len = 0u32;
        // SAFETY: size query with a null buffer; fails with the needed length.
        unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(last_error());
        }
        // u64 storage keeps TOKEN_USER suitably aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` has at least `len` bytes.
        if unsafe {
            GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
        } == 0
        {
            return Err(last_error());
        }
        // SAFETY: the call filled a TOKEN_USER at the start of `buf`.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut s: *mut u16 = ptr::null_mut();
        // SAFETY: `sid` points into `buf`, alive for this call.
        if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
            return Err(last_error());
        }
        // SAFETY: the OS returned a LocalAlloc'd string that nothing else frees.
        let s = unsafe { Local::from_raw(s.cast()) };
        // SAFETY: a NUL-terminated wide string from the OS.
        Ok(unsafe { s.to_string_lossy() })
    }

    /// The per-user pipe path.
    pub fn pipe_name() -> io::Result<String> {
        Ok(format!(r"\\.\pipe\shush-{}", current_user_sid()?))
    }

    /// Executable path of process `pid`.
    pub fn process_image(pid: u32) -> io::Result<PathBuf> {
        // SAFETY: plain call; the result is checked.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h == 0 {
            return Err(last_error());
        }
        let h = Owned(h);
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` holds `len` u16s.
        if unsafe {
            QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        } == 0
        {
            return Err(last_error());
        }
        Ok(PathBuf::from(std::ffi::OsString::from_wide(
            &buf[..len as usize],
        )))
    }

    /// Accepts connections on the shush pipe.
    pub struct PipeListener {
        name: Vec<u16>,
        sd: Local,
        /// The instance the next client connects to. Always present: it is
        /// what keeps the name ours while no connection is open.
        next: File,
    }

    impl PipeListener {
        /// Creates the first pipe instance. Fails with [`PipeError::NameTaken`]
        /// if any process already created this name.
        pub fn bind(name: &str) -> Result<Self, PipeError> {
            let sd = Local::from_sddl(&format!("D:P(A;;GA;;;{})", current_user_sid()?))?;
            let name = wide(name);
            let next = Self::instance(&name, &sd, true)?;
            Ok(Self { name, sd, next })
        }

        fn instance(name: &[u16], sd: &Local, first: bool) -> Result<File, PipeError> {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.as_ptr(),
                bInheritHandle: 0,
            };
            let flags = PIPE_ACCESS_DUPLEX
                | if first {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                };
            // SAFETY: valid name and security attributes that outlive the call.
            let h = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    flags,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    BUFFER,
                    BUFFER,
                    0,
                    &sa,
                )
            };
            if h == INVALID_HANDLE_VALUE {
                // SAFETY: plain call.
                let code = unsafe { GetLastError() };
                // FIRST_PIPE_INSTANCE on an existing name, or an instance of a
                // pipe whose DACL (someone else's) denies us.
                return Err(if code == ERROR_ACCESS_DENIED {
                    PipeError::NameTaken
                } else {
                    io::Error::from_raw_os_error(code as i32).into()
                });
            }
            // SAFETY: a fresh, owned handle; File closes it.
            Ok(unsafe { File::from_raw_handle(h as _) })
        }

        /// Blocks until a client connects, then returns that connection and
        /// prepares the next instance. A client that left before it was
        /// accepted is skipped. On error the name stays held and the listener
        /// can be used again.
        pub fn accept(&mut self) -> Result<PipeConn, PipeError> {
            loop {
                let h = self.next.as_raw_handle() as HANDLE;
                // SAFETY: a valid pipe handle; synchronous (no OVERLAPPED).
                if unsafe { ConnectNamedPipe(h, ptr::null_mut()) } != 0 {
                    break;
                }
                // SAFETY: plain call.
                match unsafe { GetLastError() } {
                    ERROR_PIPE_CONNECTED => break,
                    // The client already closed its end: reuse the instance.
                    ERROR_NO_DATA => self.disconnect()?,
                    code => {
                        // Best effort; the connect error is the one to report.
                        let _ = self.disconnect();
                        return Err(io::Error::from_raw_os_error(code as i32).into());
                    }
                }
            }
            match Self::instance(&self.name, &self.sd, false) {
                Ok(next) => Ok(PipeConn {
                    pipe: std::mem::replace(&mut self.next, next),
                }),
                Err(e) => {
                    // No replacement: drop the client, not the instance.
                    let _ = self.disconnect();
                    Err(e)
                }
            }
        }

        /// Replaces the pending instance with a fresh one; fails while new
        /// instances cannot be created. The old one is closed only after the
        /// new one exists, so the name stays held.
        pub fn rearm(&mut self) -> Result<(), PipeError> {
            self.next = Self::instance(&self.name, &self.sd, false)?;
            Ok(())
        }

        /// Returns the pending instance to the not-connected state, keeping its
        /// handle (and so the name).
        fn disconnect(&self) -> io::Result<()> {
            // SAFETY: a valid server-side pipe handle.
            if unsafe { DisconnectNamedPipe(self.next.as_raw_handle() as HANDLE) } == 0 {
                return Err(last_error());
            }
            Ok(())
        }
    }

    /// One accepted connection; read and write it as a [`File`].
    pub struct PipeConn {
        /// The connected pipe.
        pub pipe: File,
    }

    impl PipeConn {
        /// Executable of the connected client.
        pub fn client_image(&self) -> io::Result<PathBuf> {
            let mut pid = 0u32;
            // SAFETY: connected pipe handle and a valid out pointer.
            if unsafe { GetNamedPipeClientProcessId(self.pipe.as_raw_handle() as HANDLE, &mut pid) }
                == 0
            {
                return Err(last_error());
            }
            process_image(pid)
        }
    }

    /// Connects to the pipe as a client (what `shush-host.exe` does).
    pub fn connect(name: &str) -> io::Result<File> {
        let name = wide(name);
        // SAFETY: valid NUL-terminated name; the result is checked.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        // SAFETY: a fresh, owned handle.
        Ok(unsafe { File::from_raw_handle(h as _) })
    }

    /// Executable of the process serving a pipe the caller connected to.
    pub fn server_image(pipe: &File) -> io::Result<PathBuf> {
        let mut pid = 0u32;
        // SAFETY: connected pipe handle and a valid out pointer.
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as HANDLE, &mut pid) } == 0 {
            return Err(last_error());
        }
        process_image(pid)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::bridge::frame::{read_frame, write_frame, MAX_REQUEST};

        fn test_name(tag: &str) -> String {
            let mut r = [0u8; 8];
            crate::crypto::fill_random(&mut r).unwrap();
            let r: String = r.iter().map(|b| format!("{b:02x}")).collect();
            format!(r"\\.\pipe\shush-test-{tag}-{r}")
        }

        #[test]
        fn sid_and_name() {
            let sid = current_user_sid().unwrap();
            assert!(sid.starts_with("S-1-"), "{sid}");
            assert!(pipe_name().unwrap().ends_with(&sid));
        }

        #[test]
        fn framed_roundtrip_with_peer_checks() {
            let name = test_name("rt");
            let mut l = PipeListener::bind(&name).unwrap();
            let client_name = name.clone();
            let client = std::thread::spawn(move || {
                let mut c = connect(&client_name).unwrap();
                let server = server_image(&c).unwrap();
                write_frame(&mut c, b"{\"ping\":1}", MAX_REQUEST).unwrap();
                let reply = read_frame(&mut c, MAX_REQUEST).unwrap().unwrap();
                (server, reply.to_vec())
            });
            let mut conn = l.accept().unwrap();
            let me = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
            let client_exe = std::fs::canonicalize(conn.client_image().unwrap()).unwrap();
            assert!(client_exe.as_os_str().eq_ignore_ascii_case(me.as_os_str()));
            let req = read_frame(&mut conn.pipe, MAX_REQUEST).unwrap().unwrap();
            assert_eq!(&**req, b"{\"ping\":1}");
            write_frame(&mut conn.pipe, b"{\"pong\":1}", MAX_REQUEST).unwrap();
            let (server, reply) = client.join().unwrap();
            let server = std::fs::canonicalize(server).unwrap();
            assert!(server.as_os_str().eq_ignore_ascii_case(me.as_os_str()));
            assert_eq!(reply, b"{\"pong\":1}");
        }

        /// Connects once the listener offers a free instance.
        fn connect_when_free(name: &str) -> File {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                match connect(name) {
                    Ok(c) => return c,
                    Err(e) => assert!(std::time::Instant::now() < deadline, "connect: {e}"),
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        fn assert_name_held(name: &str) {
            assert!(matches!(
                PipeListener::bind(name),
                Err(PipeError::NameTaken)
            ));
        }

        #[test]
        fn early_disconnect_is_skipped_and_name_stays_held() {
            let name = test_name("early");
            let mut l = PipeListener::bind(&name).unwrap();
            drop(connect(&name).unwrap());
            let client_name = name.clone();
            let client = std::thread::spawn(move || {
                let mut c = connect_when_free(&client_name);
                write_frame(&mut c, b"{}", MAX_REQUEST).unwrap();
                c
            });
            let mut conn = l.accept().unwrap();
            let req = read_frame(&mut conn.pipe, MAX_REQUEST).unwrap().unwrap();
            assert_eq!(&**req, b"{}");
            drop(client.join().unwrap());
            drop(conn);
            assert_name_held(&name);
        }

        #[test]
        fn failed_replacement_instance_keeps_the_name() {
            let name = test_name("noinst");
            let mut l = PipeListener::bind(&name).unwrap();
            let client = connect(&name).unwrap();
            // Make creating the next instance fail.
            let real_name = std::mem::replace(&mut l.name, wide("not a pipe name"));
            assert!(matches!(l.accept(), Err(PipeError::Io(_))));
            drop(client);
            assert_name_held(&name);

            l.name = real_name;
            let client_name = name.clone();
            let client = std::thread::spawn(move || connect_when_free(&client_name));
            l.accept().unwrap();
            client.join().unwrap();
        }

        #[test]
        fn denied_replacement_is_name_taken_until_rearmed() {
            let name = test_name("denied");
            let mut l = PipeListener::bind(&name).unwrap();
            // A pipe whose DACL admits nobody, so adding an instance is denied.
            let denied = wide(&test_name("denied-other"));
            let nobody = Local::from_sddl("D:P").unwrap();
            let _other = PipeListener::instance(&denied, &nobody, true).unwrap();

            let client = connect(&name).unwrap();
            let real_name = std::mem::replace(&mut l.name, denied);
            assert!(matches!(l.accept(), Err(PipeError::NameTaken)));
            drop(client);
            assert!(matches!(l.rearm(), Err(PipeError::NameTaken)));
            assert_name_held(&name);

            // Usable again without a client having to connect first.
            l.name = real_name;
            l.rearm().unwrap();
            let _client = connect(&name).unwrap();
            l.accept().unwrap();
            assert_name_held(&name);
        }

        #[test]
        fn squatted_name_is_detected() {
            let name = test_name("squat");
            let _squatter = PipeListener::bind(&name).unwrap();
            assert!(matches!(
                PipeListener::bind(&name),
                Err(PipeError::NameTaken)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sibling_exe_check() {
        let own = Path::new(r"C:\Program Files\shush\shush.exe");
        assert!(is_sibling_exe(
            Path::new(r"c:\program files\SHUSH\shush-host.exe"),
            own,
            "shush-host.exe"
        ));
        assert!(!is_sibling_exe(
            Path::new(r"C:\Temp\shush-host.exe"),
            own,
            "shush-host.exe"
        ));
        assert!(!is_sibling_exe(
            Path::new(r"C:\Program Files\shush\evil.exe"),
            own,
            "shush-host.exe"
        ));
    }

    #[test]
    fn sibling_exe_junction() {
        let own = std::env::current_exe().unwrap();
        let target = std::fs::canonicalize(&own).unwrap();
        let exe_name = own.file_name().unwrap().to_str().unwrap();
        assert!(is_sibling_exe(&target, &own, exe_name));
        // The reverse (junction-form peer, canonical own) must NOT match: the
        // peer is never resolved on disk (#97).
        let strip = |p: &Path| -> String {
            let s = p.to_string_lossy();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        };
        assert!(
            !is_sibling_exe(&own, &target, exe_name)
                || strip(&own).eq_ignore_ascii_case(&strip(&target))
        );
    }

    #[test]
    fn peer_path_is_not_resolved_on_disk() {
        // A peer path that only matches after canonicalization (".." segment)
        // must not match: the peer is compared lexically (#97).
        let own = std::env::current_exe().unwrap();
        let dir = own.parent().unwrap();
        let exe_name = own.file_name().unwrap().to_str().unwrap();
        let dir_name = dir.file_name().unwrap();
        let sneaky = dir.join("..").join(dir_name).join(exe_name);
        assert!(!is_sibling_exe(&sneaky, &own, exe_name));
    }
}
