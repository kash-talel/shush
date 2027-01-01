//! Win32 security helpers shared by [`super::pipe`] and [`super::private_dir`]: ownership of
//! `LocalAlloc`'d memory and the SDDL-to-security-descriptor conversion.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};

/// Memory from `LocalAlloc` (SID strings, security descriptors), freed on drop.
pub(crate) struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by an API that documents LocalFree (see `from_raw`).
            unsafe { LocalFree(self.0 as _) };
        }
    }
}

// SAFETY: uniquely owned memory that is only read after creation, and LocalFree may be called
// from any thread.
unsafe impl Send for Local {}

impl Local {
    /// Takes ownership of `p`.
    ///
    /// # Safety
    /// `p` must be null or a live `LocalAlloc`'d block that nothing else frees.
    pub(crate) unsafe fn from_raw(p: *mut c_void) -> Self {
        Self(p)
    }

    /// The security descriptor described by `sddl`.
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide: Vec<u16> = std::ffi::OsStr::new(sddl)
            .encode_wide()
            .chain([0])
            .collect();
        let mut sd: *mut c_void = ptr::null_mut();
        // SAFETY: valid NUL-terminated SDDL; `sd` receives a LocalAlloc'd descriptor.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }

    /// The block, still owned by `self`: valid only while `self` is alive.
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    /// Copies the block out as a NUL-terminated UTF-16 string.
    ///
    /// # Safety
    /// The block must be non-null and hold a NUL-terminated UTF-16 string.
    pub(crate) unsafe fn to_string_lossy(&self) -> String {
        let p = self.0.cast::<u16>();
        // SAFETY: the caller guarantees a terminating NUL.
        let n = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        // SAFETY: `n` u16s are readable.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_to_descriptor() {
        let sd = Local::from_sddl("D:P(A;;GA;;;SY)").unwrap();
        assert!(!sd.as_ptr().is_null());
        assert!(Local::from_sddl("not sddl").is_err());
    }
}
