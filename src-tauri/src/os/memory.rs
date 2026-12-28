//! Process-level memory hygiene (spec §6.1, issue #6, issue #59).
//!
//! Best effort, not a guarantee:
//! - [`LockedBox`] keeps long-lived key material on its own page-aligned,
//!   `VirtualLock`ed pages, so it is not written to the pagefile while the
//!   vault is unlocked. Hibernation (`hiberfil.sys`) still captures locked
//!   pages; that is out of scope (the vault locks on suspend instead).
//! - [`LockedBytes`] provides page-aligned, `VirtualLock`ed dynamically sized
//!   storage for secret buffers (such as decrypted payloads, JSON representations,
//!   and IPC credentials) up to [`MAX_LOCKED_BYTES`]. All memory is zeroized on drop.
//! - [`harden_process`] raises the working-set quota (`SetProcessWorkingSetSize`),
//!   keeps heap memory out of Windows Error Reporting crash reports, and opts
//!   the executable out of WER uploads.
//!
//! Neither covers the WebView2 processes, which hold every secret the UI
//! has displayed or the user has typed.

#![allow(unsafe_code)] // Allocator + Win32 FFI; every block carries a SAFETY comment.

use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use zeroize::Zeroize;

/// Page size used for alignment. 4 KiB on every Windows target; a larger
/// real page size only means two boxes may share a page, which is still
/// correct (see [`LockedBox`] drop) but locks slightly less precisely.
const PAGE: usize = 4096;

/// Maximum payload size that will be page-locked with `VirtualLock` (32 MiB).
/// Payloads exceeding this cap remain in zeroized memory but are pageable,
/// preventing exhaustion of the working-set quota (issue #59).
pub const MAX_LOCKED_BYTES: usize = 32 * 1024 * 1024;

/// A heap value on its own locked pages, zeroized before it is freed.
///
/// Each box owns whole pages, so unlocking one box on drop never unlocks
/// another box's memory. `T` should be plain data (keys, not `Vec`s): only
/// the inline bytes are locked.
pub struct LockedBox<T: Zeroize> {
    ptr: NonNull<T>,
    locked: bool,
}

// SAFETY: `LockedBox<T>` owns its `T` exclusively, like `Box<T>`.
unsafe impl<T: Zeroize + Send> Send for LockedBox<T> {}
unsafe impl<T: Zeroize + Sync> Sync for LockedBox<T> {}

impl<T: Zeroize> LockedBox<T> {
    fn layout() -> Layout {
        let size = core::mem::size_of::<T>().max(1).next_multiple_of(PAGE);
        let align = core::mem::align_of::<T>().max(PAGE);
        Layout::from_size_align(size, align).expect("valid page layout")
    }

    /// Moves `value` onto locked pages. Prefer passing a zeroed value and
    /// filling it in place through `DerefMut`, so the secret never exists
    /// outside the locked pages.
    pub fn new(value: T) -> Self {
        let layout = Self::layout();
        // SAFETY: layout has non-zero size.
        let raw = unsafe { alloc(layout) } as *mut T;
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout)
        };
        // SAFETY: freshly allocated, correctly aligned for T.
        unsafe { ptr.as_ptr().write(value) };
        let locked = sys::lock(ptr.as_ptr().cast(), layout.size());
        Self { ptr, locked }
    }

    /// Whether `VirtualLock` succeeded. Failure (working-set quota) leaves
    /// the value usable but pageable.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl<T: Zeroize> Deref for LockedBox<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: ptr is valid and initialized for the life of self.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T: Zeroize> DerefMut for LockedBox<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: ptr is valid, initialized and uniquely owned.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T: Zeroize> Drop for LockedBox<T> {
    fn drop(&mut self) {
        let layout = Self::layout();
        let p = self.ptr.as_ptr();
        // SAFETY: p is valid and initialized; it is never used after this.
        unsafe {
            (*p).zeroize();
            core::ptr::drop_in_place(p);
        }
        if self.locked {
            sys::unlock(p.cast(), layout.size());
        }
        // SAFETY: allocated in `new` with the same layout.
        unsafe { dealloc(p.cast(), layout) };
    }
}

impl<T: Zeroize> core::fmt::Debug for LockedBox<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LockedBox([REDACTED])")
    }
}

/// A dynamically sized, page-aligned byte buffer that locks its memory
/// with `VirtualLock` (up to [`MAX_LOCKED_BYTES`]) and zeroizes all allocated
/// memory on drop before freeing it (spec §6.1, issue #59).
pub struct LockedBytes {
    ptr: NonNull<u8>,
    len: usize,
    capacity: usize,
    locked: bool,
}

// SAFETY: `LockedBytes` owns its allocation exclusively.
unsafe impl Send for LockedBytes {}
unsafe impl Sync for LockedBytes {}

impl LockedBytes {
    fn alloc_layout(capacity: usize) -> (Layout, usize) {
        let size = capacity.max(PAGE).next_multiple_of(PAGE);
        let layout = Layout::from_size_align(size, PAGE).expect("valid page layout");
        (layout, size)
    }

    /// Creates an empty buffer with zero capacity.
    pub fn empty() -> Self {
        Self {
            ptr: NonNull::dangling(),
            len: 0,
            capacity: 0,
            locked: false,
        }
    }

    /// Allocates page-aligned, locked memory with at least `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity == 0 {
            return Self::empty();
        }
        let (layout, cap) = Self::alloc_layout(capacity);
        // SAFETY: layout has non-zero size and valid page alignment.
        let raw = unsafe { alloc(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout);
        };
        // Zero all memory up front so uninitialized capacity never leaks secrets.
        unsafe { ptr.as_ptr().write_bytes(0, cap) };
        let locked = if cap <= MAX_LOCKED_BYTES {
            sys::lock(raw.cast(), cap)
        } else {
            false
        };
        Self {
            ptr,
            len: 0,
            capacity: cap,
            locked,
        }
    }

    /// Creates a `LockedBytes` from an existing `Vec<u8>`, copying into locked memory
    /// and zeroizing the source `Vec`.
    pub fn new(mut v: Vec<u8>) -> Self {
        let mut lb = Self::with_capacity(v.len());
        lb.extend_from_slice(&v);
        v.zeroize();
        lb
    }

    /// Creates a `LockedBytes` by copying from a slice.
    pub fn from_slice(slice: &[u8]) -> Self {
        let mut lb = Self::with_capacity(slice.len());
        lb.extend_from_slice(slice);
        lb
    }

    /// Number of bytes currently written in the buffer.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Total allocated capacity in bytes (always page-aligned).
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns `true` if the buffer contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether `VirtualLock` succeeded for this buffer.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Borrows the buffer's contents as a byte slice.
    pub fn as_slice(&self) -> &[u8] {
        if self.capacity == 0 {
            &[]
        } else {
            // SAFETY: ptr is valid and initialized for `self.len` bytes.
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }
    }

    /// Borrows the buffer's contents as a mutable byte slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.capacity == 0 {
            &mut []
        } else {
            // SAFETY: ptr is valid and initialized for `self.len` bytes.
            unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
        }
    }

    /// Reserves capacity for at least `additional` more bytes.
    pub fn reserve(&mut self, additional: usize) {
        let needed = self.len.checked_add(additional).expect("capacity overflow");
        if needed <= self.capacity {
            return;
        }
        let new_cap = (self.capacity * 2).max(PAGE).max(needed);
        let (new_layout, actual_cap) = Self::alloc_layout(new_cap);
        // SAFETY: layout has non-zero size.
        let raw = unsafe { alloc(new_layout) };
        let Some(new_ptr) = NonNull::new(raw) else {
            handle_alloc_error(new_layout);
        };
        unsafe { new_ptr.as_ptr().write_bytes(0, actual_cap) };
        let new_locked = if actual_cap <= MAX_LOCKED_BYTES {
            sys::lock(raw.cast(), actual_cap)
        } else {
            false
        };

        if self.capacity > 0 {
            // Copy existing bytes to the new locked allocation
            unsafe {
                core::ptr::copy_nonoverlapping(self.ptr.as_ptr(), new_ptr.as_ptr(), self.len);
                // Zeroize entire old buffer before deallocation
                core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.capacity).zeroize();
            }
            if self.locked {
                sys::unlock(self.ptr.as_ptr().cast(), self.capacity);
            }
            let (old_layout, _) = Self::alloc_layout(self.capacity);
            unsafe { dealloc(self.ptr.as_ptr(), old_layout) };
        }

        self.ptr = new_ptr;
        self.capacity = actual_cap;
        self.locked = new_locked;
    }

    /// Appends a single byte to the buffer.
    pub fn push(&mut self, byte: u8) {
        self.reserve(1);
        unsafe {
            self.ptr.as_ptr().add(self.len).write(byte);
        }
        self.len += 1;
    }

    /// Appends a slice of bytes to the buffer.
    pub fn extend_from_slice(&mut self, slice: &[u8]) {
        self.reserve(slice.len());
        unsafe {
            core::ptr::copy_nonoverlapping(
                slice.as_ptr(),
                self.ptr.as_ptr().add(self.len),
                slice.len(),
            );
        }
        self.len += slice.len();
    }

    /// Resizes the buffer in place so that `len` equals `new_len`.
    /// New bytes are initialized with `value`; truncated bytes are zeroized.
    pub fn resize(&mut self, new_len: usize, value: u8) {
        if new_len > self.len {
            let additional = new_len - self.len;
            self.reserve(additional);
            unsafe {
                core::ptr::write_bytes(self.ptr.as_ptr().add(self.len), value, additional);
            }
        } else if new_len < self.len {
            // Zeroize truncated portion
            unsafe {
                core::slice::from_raw_parts_mut(self.ptr.as_ptr().add(new_len), self.len - new_len)
                    .zeroize();
            }
        }
        self.len = new_len;
    }

    /// Shortens the buffer, keeping the first `len` elements and zeroizing the rest.
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            unsafe {
                core::slice::from_raw_parts_mut(self.ptr.as_ptr().add(len), self.len - len)
                    .zeroize();
            }
            self.len = len;
        }
    }

    /// Clears the buffer, truncating its length to 0 and zeroizing its content.
    pub fn clear(&mut self) {
        self.truncate(0);
    }
}

impl Default for LockedBytes {
    fn default() -> Self {
        Self::empty()
    }
}

impl Clone for LockedBytes {
    fn clone(&self) -> Self {
        Self::from_slice(self.as_slice())
    }
}

impl Deref for LockedBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for LockedBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for LockedBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsMut<[u8]> for LockedBytes {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl std::io::Write for LockedBytes {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Zeroize for LockedBytes {
    fn zeroize(&mut self) {
        if self.capacity > 0 {
            unsafe {
                core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.capacity).zeroize();
            }
            self.len = 0;
        }
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        if self.capacity > 0 {
            let (layout, _) = Self::alloc_layout(self.capacity);
            let p = self.ptr.as_ptr();
            unsafe {
                // Wipe entire capacity so unused padding bytes are also cleared.
                core::slice::from_raw_parts_mut(p, self.capacity).zeroize();
            }
            if self.locked {
                sys::unlock(p.cast(), self.capacity);
            }
            unsafe { dealloc(p, layout) };
        }
    }
}

impl core::fmt::Debug for LockedBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LockedBytes([REDACTED; {}])", self.len)
    }
}

/// Keeps heap memory out of crash reports, raises working set quota, and opts out of WER uploads.
/// Call once at startup. Failures are ignored: hardening is best effort.
pub fn harden_process() {
    sys::harden_process();
}

/// Scans committed process memory for occurrences of `needle`.
/// Returns the number of occurrences found outside the memory occupied by `needle` itself.
/// Used by memory-hygiene regression tests to verify that secrets do not linger in heap.
pub fn count_occurrences_in_process_memory(needle: &[u8]) -> usize {
    // Scans run one at a time: a concurrent scan's 8 KiB read buffer holds copies of
    // whatever pages it just read (including other tests' canary literals), and the
    // other scan would count those copies as leaks.
    static SCAN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = SCAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    sys::count_occurrences_in_process_memory(needle)
}

/// Wipes an IPC raw body buffer, spare capacity included, before Tauri drops
/// it, so plaintext credentials do not stay in its heap (issue #59).
///
/// Tauri hands commands only `&InvokeBody`, so this writes to a buffer whose
/// `Vec` is behind a shared reference. That is allowed because a shared
/// reference freezes the `Vec`'s own fields, not the heap bytes behind its raw
/// pointer (the Rust Reference's immutability rule follows references and
/// `Box`es only). The write must go through that raw pointer with its original
/// write permission, so it takes the whole `Vec`: a `&[u8]`, or a pointer from
/// `as_ptr()`, is read-only and writing through it is undefined behaviour
/// (issue #253).
///
/// # Safety
///
/// While this runs and afterwards, no `&[u8]` borrowed from `buf` before the
/// call may be used, and no other thread may access its contents.
#[allow(clippy::ptr_arg)] // A slice would lose the permission to write.
pub unsafe fn wipe_ipc_buffer(buf: &Vec<u8>) {
    // SAFETY: a bitwise copy of the `Vec` header shares the allocation and its
    // write permission. `ManuallyDrop` means only the original ever frees it.
    // The caller guarantees nothing else is using the bytes.
    let mut alias = ManuallyDrop::new(unsafe { core::ptr::read(buf) });
    // Slices only, not `Vec::zeroize`: a method given the `&mut Vec` could
    // reallocate or free the buffer that the original still owns.
    alias.spare_capacity_mut().zeroize();
    alias.as_mut_slice().zeroize();
}

#[cfg(windows)]
mod sys {
    use super::PAGE;
    use core::mem::size_of;
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::ErrorReporting::{
        WerAddExcludedApplication, WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualLock, VirtualQuery, VirtualUnlock, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD,
        PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};

    pub fn lock(p: *const core::ffi::c_void, len: usize) -> bool {
        // SAFETY: [p, p+len) is a live allocation owned by the caller.
        if unsafe { VirtualLock(p, len) != 0 } {
            return true;
        }
        // If VirtualLock failed (working set quota), try raising working set size and retry
        let h = unsafe { GetCurrentProcess() };
        let min_ws = (len + 32 * 1024 * 1024).next_multiple_of(PAGE);
        let max_ws = min_ws * 4;
        unsafe {
            SetProcessWorkingSetSize(h, min_ws, max_ws);
            VirtualLock(p, len) != 0
        }
    }

    pub fn unlock(p: *const core::ffi::c_void, len: usize) {
        // SAFETY: same range that was locked.
        unsafe { VirtualUnlock(p, len) };
    }

    pub fn harden_process() {
        // SAFETY: plain flag setter on the current process.
        unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
        // Per-user (HKCU) exclusion of this executable name from WER
        // reporting; no elevation needed.
        if let Some(name) = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_owned()))
        {
            use std::os::windows::ffi::OsStrExt;
            let wide: Vec<u16> = name.encode_wide().chain(Some(0)).collect();
            // SAFETY: NUL-terminated UTF-16 string alive for the call.
            unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
        }
        // Raise working-set quota so VirtualLock can lock payloads up to 32 MiB.
        let h = unsafe { GetCurrentProcess() };
        unsafe {
            SetProcessWorkingSetSize(h, 32 * 1024 * 1024, 128 * 1024 * 1024);
        }
    }

    /// Whether a committed region with this protection can be read, and so
    /// could hold a copy of a secret. Executable readable pages count too (#263).
    pub(super) fn is_scannable(protect: u32) -> bool {
        const READABLE: u32 = PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY;
        (protect & READABLE) != 0 && (protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
    }

    /// Copies this process's memory at `address` into `buf` and returns how many
    /// leading bytes of `buf` are valid. A failed call can still have copied a
    /// prefix, which must be searched.
    fn read_memory(address: usize, buf: &mut [u8]) -> usize {
        let mut bytes_read = 0usize;
        // SAFETY: the kernel validates the source range and reports failure
        // instead of faulting; `buf` is writable for `buf.len()` bytes.
        unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                address as *const core::ffi::c_void,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut bytes_read,
            );
        }
        bytes_read.min(buf.len())
    }

    /// Calls `found` with every offset in `bytes` where `needle` starts, overlapping
    /// matches included.
    ///
    /// Must not allocate: a heap allocation during a scan could reuse, and so
    /// overwrite, the freed block that holds the leak the scan is looking for.
    ///
    /// Skips blocks without the needle's first byte. `contains` on bytes is a fast
    /// search inside the prebuilt standard library, while a loop over every offset
    /// is unoptimised in test builds and made the scanner tests take over a minute.
    pub(super) fn find_all(bytes: &[u8], needle: &[u8], mut found: impl FnMut(usize)) {
        const BLOCK: usize = 128;
        let Some(first) = needle.first() else {
            return;
        };
        for (n, block) in bytes.chunks(BLOCK).enumerate() {
            if !block.contains(first) {
                continue;
            }
            for (i, byte) in block.iter().enumerate() {
                let at = n * BLOCK + i;
                if byte == first && bytes[at..].starts_with(needle) {
                    found(at);
                }
            }
        }
    }

    /// Counts matches in the readable parts of `[start, end)`, reading through
    /// `chunk`. A page may have changed protection or been decommitted since it
    /// was queried, so a chunk that cannot be read whole is read page by page
    /// (#263). `chunk` is left holding scanned bytes: the caller wipes it.
    pub(super) fn scan_range(start: usize, end: usize, needle: &[u8], chunk: &mut [u8]) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let needle_start = needle.as_ptr() as usize;
        let needle_end = needle_start + needle.len();
        // The read buffer lives in this process too, so its stale contents (a copy of
        // an earlier chunk) are visible when the scan reaches it; skip them.
        let chunk_start = chunk.as_ptr() as usize;
        let chunk_end = chunk_start + chunk.len();
        let search = |address: usize, bytes: &[u8]| {
            let mut matches = 0;
            find_all(bytes, needle, |i| {
                let at = address + i;
                if !(at >= needle_start && at < needle_end)
                    && !(at < chunk_end && at + needle.len() > chunk_start)
                {
                    matches += 1;
                }
            });
            matches
        };

        let mut count = 0;
        let mut cur = start;
        // Read in chunks with overlap so needles spanning chunk boundaries match
        let overlap = needle.len() - 1;
        while cur < end {
            let to_read = (end - cur).min(chunk.len());
            if read_memory(cur, &mut chunk[..to_read]) == to_read {
                count += search(cur, &chunk[..to_read]);
            } else {
                // Search each unbroken run of readable bytes, so a needle that
                // crosses a page boundary inside a run still matches.
                let mut run = 0;
                let mut off = 0;
                while off < to_read {
                    let len = (PAGE - (cur + off) % PAGE).min(to_read - off);
                    let got = read_memory(cur + off, &mut chunk[off..off + len]);
                    if got < len {
                        count += search(cur + run, &chunk[run..off + got]);
                        run = off + len;
                    }
                    off += len;
                }
                count += search(cur + run, &chunk[run..to_read]);
            }
            if to_read <= overlap {
                break;
            }
            cur += to_read - overlap;
        }
        count
    }

    pub fn count_occurrences_in_process_memory(needle: &[u8]) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let mut count = 0;
        let mut address = 0usize;
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let mut chunk = [0u8; 8192];

        while unsafe {
            VirtualQuery(
                address as *const core::ffi::c_void,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        } != 0
        {
            if mbi.State == MEM_COMMIT && is_scannable(mbi.Protect) {
                let base = mbi.BaseAddress as usize;
                count += scan_range(base, base + mbi.RegionSize, needle, &mut chunk);
            }
            let next_addr = mbi.BaseAddress as usize + mbi.RegionSize;
            if next_addr <= address {
                break;
            }
            address = next_addr;
        }
        // Leave no copy of scanned pages behind on this stack.
        zeroize::Zeroize::zeroize(&mut chunk[..]);
        count
    }
}

#[cfg(not(windows))]
mod sys {
    pub fn lock(_: *const core::ffi::c_void, _: usize) -> bool {
        false
    }
    pub fn unlock(_: *const core::ffi::c_void, _: usize) {}
    pub fn harden_process() {}
    pub fn count_occurrences_in_process_memory(_needle: &[u8]) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Zeroize)]
    struct Keys([u8; 96]);

    impl Default for Keys {
        fn default() -> Self {
            Keys([0; 96])
        }
    }

    #[test]
    fn page_aligned_and_locked() {
        let mut b = LockedBox::new(Keys::default());
        b.0.fill(0x5A);
        assert_eq!(b.0[95], 0x5A);
        assert_eq!((&*b as *const Keys as usize) % PAGE, 0);
        #[cfg(windows)]
        assert!(b.is_locked(), "VirtualLock of one page should succeed");
        assert_eq!(format!("{b:?}"), "LockedBox([REDACTED])");
    }

    #[test]
    fn boxes_do_not_share_pages() {
        let a = LockedBox::new(Keys::default());
        let b = LockedBox::new(Keys::default());
        let (pa, pb) = (&*a as *const Keys as usize, &*b as *const Keys as usize);
        assert!(pa.abs_diff(pb) >= PAGE);
    }

    #[test]
    fn drop_runs_zeroize() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static WIPED: AtomicBool = AtomicBool::new(false);
        struct Probe;
        impl Zeroize for Probe {
            fn zeroize(&mut self) {
                WIPED.store(true, Ordering::SeqCst);
            }
        }
        drop(LockedBox::new(Probe));
        assert!(WIPED.load(Ordering::SeqCst));
    }

    #[test]
    fn locked_bytes_page_aligned_and_locked() {
        let mut b = LockedBytes::with_capacity(64);
        assert_eq!(b.len(), 0);
        assert!(b.capacity() >= PAGE);
        assert_eq!((b.as_mut_slice().as_ptr() as usize) % PAGE, 0);
        #[cfg(windows)]
        assert!(b.is_locked(), "VirtualLock of one page should succeed");
        b.extend_from_slice(b"hello locked world");
        assert_eq!(&b[..], b"hello locked world");
        assert_eq!(format!("{b:?}"), "LockedBytes([REDACTED; 18])");
    }

    #[test]
    fn locked_bytes_resizing_and_growth() {
        let mut b = LockedBytes::new(b"initial".to_vec());
        assert_eq!(&b[..], b"initial");
        b.extend_from_slice(&[42; 5000]); // crosses page boundary
        assert_eq!(b.len(), 5007);
        assert_eq!(b[0..7], *b"initial");
        assert_eq!(b[7], 42);
        assert_eq!(b[5006], 42);
        #[cfg(windows)]
        assert!(b.is_locked(), "Growth retains VirtualLock");

        b.truncate(4);
        assert_eq!(&b[..], b"init");
        b.clear();
        assert_eq!(b.len(), 0);
    }

    #[test]
    fn wipe_ipc_buffer_zeroes_whole_capacity_and_keeps_length() {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&[0xAA; 64]);
        buf.truncate(40); // Stale bytes now sit in the spare capacity too.

        // SAFETY: no borrow of `buf` is live and no other thread has it.
        unsafe { wipe_ipc_buffer(&buf) };

        assert_eq!(buf.len(), 40);
        assert_eq!(buf, [0; 40]);
        // SAFETY: the wipe wrote every byte up to the capacity, so the spare
        // bytes are initialised.
        let whole = unsafe { core::slice::from_raw_parts(buf.as_ptr(), buf.capacity()) };
        assert!(whole.iter().all(|&b| b == 0));

        // An empty Vec has no allocation to write to.
        // SAFETY: as above.
        unsafe { wipe_ipc_buffer(&Vec::new()) };
    }

    #[test]
    fn memory_scanner_detects_and_verifies_wiping() {
        // High entropy distinct canary token, built at runtime from a reversed literal so
        // the real byte string is in no source file other tests read as text (#239).
        let canary_owned = zeroize::Zeroizing::new(
            std::hint::black_box(b"__0987654321_TSET_ENEIGYH_MEM_TERCES_YRANAC__")
                .iter()
                .rev()
                .copied()
                .collect::<Vec<u8>>(),
        );
        let canary: &[u8] = &canary_owned;
        // Before LockedBytes exists, no copy other than the needle itself may be found
        #[cfg(windows)]
        {
            let count_before = count_occurrences_in_process_memory(canary);
            assert_eq!(
                count_before, 0,
                "Canary should not exist prior to allocation"
            );
        }

        // Allocate canary inside LockedBytes
        {
            let locked = LockedBytes::from_slice(canary);
            #[cfg(windows)]
            {
                let count_during = count_occurrences_in_process_memory(canary);
                assert!(
                    count_during >= 1,
                    "Canary must be detected while active in memory"
                );
            }
            drop(locked);
        }

        // After dropping LockedBytes, canary must be wiped
        #[cfg(windows)]
        {
            let count_after = count_occurrences_in_process_memory(canary);
            assert_eq!(count_after, 0, "Canary must be zeroized after drop");
        }
    }

    /// Built at runtime from a reversed literal (see the canary comment above), so
    /// only the returned buffer and what the test writes hold the real bytes.
    #[cfg(windows)]
    fn canary_from(reversed: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(
            std::hint::black_box(reversed)
                .iter()
                .rev()
                .copied()
                .collect(),
        )
    }

    /// Private committed read/write pages, wiped and released on drop.
    #[cfg(windows)]
    struct Pages {
        ptr: *mut u8,
        count: usize,
    }

    #[cfg(windows)]
    impl Pages {
        fn new(count: usize) -> Self {
            use windows_sys::Win32::System::Memory::{
                VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
            };
            // SAFETY: a fresh allocation at an address the system chooses.
            let ptr = unsafe {
                VirtualAlloc(
                    core::ptr::null(),
                    count * PAGE,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            assert!(!ptr.is_null(), "VirtualAlloc failed");
            Self {
                ptr: ptr.cast(),
                count,
            }
        }

        fn write(&mut self, offset: usize, bytes: &[u8]) {
            assert!(offset + bytes.len() <= self.count * PAGE);
            // SAFETY: in bounds, and written only while the pages are writable.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(offset), bytes.len());
            }
        }

        fn protect(&mut self, page: usize, count: usize, protect: u32) {
            use windows_sys::Win32::System::Memory::VirtualProtect;
            assert!(page + count <= self.count);
            let mut old = 0;
            // SAFETY: whole pages of this allocation.
            let ok = unsafe {
                VirtualProtect(
                    self.ptr.add(page * PAGE).cast(),
                    count * PAGE,
                    protect,
                    &mut old,
                )
            };
            assert_ne!(ok, 0, "VirtualProtect failed");
        }
    }

    #[cfg(windows)]
    impl Drop for Pages {
        fn drop(&mut self) {
            use windows_sys::Win32::System::Memory::{VirtualFree, MEM_RELEASE, PAGE_READWRITE};
            self.protect(0, self.count, PAGE_READWRITE);
            // SAFETY: the whole allocation is writable again and not used after.
            unsafe {
                core::slice::from_raw_parts_mut(self.ptr, self.count * PAGE).zeroize();
                VirtualFree(self.ptr.cast(), 0, MEM_RELEASE);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn memory_scanner_reads_executable_pages() {
        use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE};
        let canary = canary_from(b"__5544332211_EGAP_ELBATUCEXE_YRANAC__");
        for protect in [PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE] {
            let mut pages = Pages::new(1);
            pages.write(128, &canary);
            pages.protect(0, 1, protect);
            assert!(
                count_occurrences_in_process_memory(&canary) >= 1,
                "canary missed in a page with protection {protect:#x}"
            );
        }
    }

    /// `PAGE_EXECUTE_WRITECOPY` cannot be set on private pages, so the flags are
    /// also checked directly.
    #[cfg(windows)]
    #[test]
    fn memory_scanner_covers_every_readable_protection() {
        use windows_sys::Win32::System::Memory::{
            PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
            PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
        };
        for protect in [
            PAGE_READONLY,
            PAGE_READWRITE,
            PAGE_WRITECOPY,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ] {
            assert!(sys::is_scannable(protect), "{protect:#x}");
            assert!(!sys::is_scannable(protect | PAGE_GUARD), "{protect:#x}");
        }
        assert!(!sys::is_scannable(PAGE_NOACCESS));
        assert!(!sys::is_scannable(PAGE_EXECUTE));
    }

    /// The block-skipping search must find exactly what comparing at every offset finds.
    #[cfg(windows)]
    #[test]
    fn find_all_matches_a_plain_search() {
        // A small alphabet, so partial, overlapping and block-crossing matches are common.
        let mut state = 0x2545_F491u32;
        let mut hay = vec![0u8; 5000];
        for b in &mut hay {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *b = (state % 3) as u8;
        }
        hay[1000..2000].fill(9); // Blocks without the first byte are skipped.
        for start in [0, 1, 127, 128, 129, 255, 990, 1995, 4990, 4999] {
            for len in [1, 2, 3, 7, 40, 130, 300] {
                let needle = &hay[start..(start + len).min(hay.len())];
                for end in [0, 1, 127, 128, 129, 2500, hay.len()] {
                    let plain: Vec<usize> = (0..end)
                        .filter(|&i| hay[i..end].starts_with(needle))
                        .collect();
                    let mut found = Vec::new();
                    sys::find_all(&hay[..end], needle, |at| found.push(at));
                    assert_eq!(found, plain, "{start} {len} {end}");
                }
            }
        }
        sys::find_all(&hay, &[], |at| panic!("empty needle matched at {at}"));
    }

    /// The range holds a page that cannot be read, as when a page changes between
    /// the scanner's query and its read (#263).
    #[cfg(windows)]
    #[test]
    fn memory_scanner_searches_around_an_unreadable_page() {
        use windows_sys::Win32::System::Memory::PAGE_NOACCESS;
        let canary = canary_from(b"__1122334455_EGAP_ELBADAERNU_YRANAC__");
        let mut pages = Pages::new(4);
        // Across the first page boundary, and just before the unreadable page.
        pages.write(PAGE - 10, &canary);
        pages.write(2 * PAGE - canary.len(), &canary);
        // Just after it, and in the last page.
        pages.write(3 * PAGE, &canary);
        pages.write(4 * PAGE - canary.len(), &canary);
        pages.protect(2, 1, PAGE_NOACCESS);

        let base = pages.ptr as usize;
        let mut chunk = [0u8; 8192];
        // Aligned chunks, then unaligned ones that cover parts of three pages.
        let aligned = sys::scan_range(base, base + 4 * PAGE, &canary, &mut chunk);
        let unaligned = sys::scan_range(base + 100, base + 4 * PAGE, &canary, &mut chunk);
        chunk.zeroize();
        assert_eq!(aligned, 4);
        assert_eq!(unaligned, 4);
    }
}
