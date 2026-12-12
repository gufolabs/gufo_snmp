// ------------------------------------------------------------------------
// Gufo SNMP: Bump Arena
// ------------------------------------------------------------------------
// Copyright (C) 2026, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

//! A small per-operation bump arena.
//!
//! Allocations are cheap: align the cursor and store it. Memory is
//! reclaimed by [`Arena::reset`] rather than by per-allocation
//! frees, so parsed structures can be stored in ordinary
//! `Vec<T, &Arena>` values (interior-mutable cursor cells let a
//! shared `&Arena` implement [`std::alloc::Allocator`]).
//!
//! Storage is a list of raw chunks, linked newest-first. A new
//! chunk is appended on demand; older chunks are kept alive while
//! the epoch runs — live pointers into them (including `Vec`
//! buffers mid-growth) must stay valid — and freed on `reset`,
//! which keeps the largest chunk for reuse. `reset` and `Drop`
//! are the only places that touch the system allocator.
//!
//! Chunks are intentionally not zero-filled: allocations are
//! fully written before use, and `reset` must stay cheap.
//!
//! The arena is neither thread-safe in practice nor intended
//! for concurrent use: a single operation owns it at a time,
//! and the socket holding it is accessed from one thread at a
//! time (Python GIL serializes session use).

use crate::error::{SnmpError, SnmpResult};
use std::alloc::{AllocError, Allocator, Layout};
use std::cell::Cell;
use std::ptr::{self, NonNull};
use std::slice;

// The minimum data size of a chunk in bytes
const MIN_SIZE: usize = 4096;
// The data-area alignment of a chunk. Covers every type
// the arena will ever hold (u8 slices, `SnmpVar` (align 8)).
const ALIGN: usize = 16;

/// A chunk header, stored immediately before the data area.
///
/// Chunks are linked newest-first from the arena.
#[repr(C)]
struct Chunk {
    // Previous chunk in the list (0 = none)
    next: usize,
    // Start of the data area (aligned to `ALIGN`)
    base: usize,
    // Capacity of the data area
    cap: usize,
}

/// A small bump arena for per-operation allocations.
pub struct Arena {
    // Current (newest) chunk (0 = none)
    head: Cell<usize>,
    // Cursor inside the current chunk data area
    offset: Cell<usize>,
    // Bytes used in the current epoch, including
    // alignment slack
    used: Cell<usize>,
}

// SAFETY: the cursor cells are interior-mutable, so auto-`Sync`
// is not derivable. The `#[pyclass]` socket that owns the arena
// is required to be `Sync` by pyo3, but in practice the socket
// is accessed through `&mut` from one thread at a time (Python
// GIL serializes session use), so no `&Arena` is ever shared
// across threads concurrently.
unsafe impl Sync for Arena {}

impl Default for Arena {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        // Free all chunks
        let mut h = self.head.get();
        while h != 0 {
            // SAFETY: h is a live chunk in the arena list
            let ch = unsafe { &*(h as *const Chunk) };
            let next = ch.next;
            Self::free_chunk(h);
            h = next;
        }
        self.head.set(0);
    }
}

impl Arena {
    /// Create a new empty arena
    pub const fn new() -> Self {
        Arena {
            head: Cell::new(0),
            offset: Cell::new(0),
            used: Cell::new(0),
        }
    }
    /// The number of bytes used in the current epoch
    #[inline]
    pub fn len(&self) -> usize {
        self.used.get()
    }
    /// True if no bytes are used in the current epoch
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.used.get() == 0
    }
    /// Reclaim all allocations of the current epoch.
    ///
    /// Frees every chunk except the largest one, which is kept
    /// for reuse; the kept chunk's cursor is rewound.
    pub fn reset(&self) {
        // Find the largest chunk in the list
        let mut best = 0usize;
        let mut best_cap = 0usize;
        let mut h = self.head.get();
        while h != 0 {
            // SAFETY: h is a live chunk in the arena list
            let ch = unsafe { &*(h as *const Chunk) };
            if ch.cap >= best_cap {
                best = h;
                best_cap = ch.cap;
            }
            h = ch.next;
        }
        // Free the rest
        let mut h = self.head.get();
        while h != 0 {
            // SAFETY: h is a live chunk in the arena list
            let ch = unsafe { &*(h as *const Chunk) };
            let next = ch.next;
            if h != best {
                Self::free_chunk(h);
            }
            h = next;
        }
        if best != 0 {
            // SAFETY: best is a live chunk; detach it from
            // the list (its `next` is the first field)
            unsafe { *(best as *mut usize) = 0 };
        }
        self.head.set(best);
        self.offset.set(0);
        self.used.set(0);
    }
    /// Allocate `len` bytes, fill them with `f`,
    /// and return a shared slice into the arena.
    ///
    /// The slice is valid until the next `reset`.
    #[inline]
    pub fn alloc_fill(&self, len: usize, f: impl FnOnce(&mut [u8])) -> SnmpResult<&[u8]> {
        // SAFETY: the region is fresh; the caller
        // initializes it before use.
        let p = unsafe { self.alloc_at(len, 1) }.map_err(|_| SnmpError::OutOfBuffer)?;
        // SAFETY: [p, p + len) is a fresh arena region no other
        // live borrow points at, and `f` initializes it before
        // it is exposed as a shared slice.
        unsafe {
            let s = slice::from_raw_parts_mut(p, len);
            f(s);
        }
        // SAFETY: the region stays valid until the next `reset`;
        // the arena outlives the returned reference, so the
        // slice lifetime is safely tied to `&self`.
        let sp = std::ptr::slice_from_raw_parts(p, len);
        Ok(unsafe { &*sp })
    }
    // Reserve `need` bytes aligned to `align` in the current
    // chunk, or append a new chunk when it does not fit.
    //
    // Never frees existing chunks: pointers handed out earlier
    // in the epoch (including `Vec` buffers that are currently
    // growing) must stay valid until `reset`.
    //
    // # Safety
    //
    // The returned pointer refers to uninitialized memory
    // inside a chunk. It is only handed out by the
    // `Allocator` impl, which initializes it before it
    // becomes a live value.
    #[inline]
    unsafe fn alloc_at(&self, need: usize, align: usize) -> Result<*mut u8, AllocError> {
        debug_assert!(align.is_power_of_two());
        let h = self.head.get();
        if h != 0 {
            // SAFETY: h is a live chunk in the arena list
            let ch = unsafe { &*(h as *const Chunk) };
            let off = self.offset.get();
            let start = align_up(ch.base + off, align);
            if start + need <= ch.base + ch.cap {
                let slack = start - ch.base - off;
                self.offset.set(start + need - ch.base);
                self.used.set(self.used.get() + slack + need);
                // SAFETY: [start, start + need) lies inside
                // the current chunk data area
                return Ok(start as *mut u8);
            }
        }
        // The current chunk is empty or does not fit: append
        // a new one (the old chunk stays alive in the list)
        let c = Self::alloc_chunk(core::cmp::max(need, MIN_SIZE))?;
        // SAFETY: c is a fresh chunk; link it before the
        // current head (`next` is the first field)
        unsafe { *(c as *mut usize) = h };
        // SAFETY: c is a live chunk in the arena list
        let ch = unsafe { &*(c as *const Chunk) };
        let start = align_up(ch.base, align);
        self.head.set(c);
        self.offset.set(start + need - ch.base);
        self.used.set(self.used.get() + (start - ch.base) + need);
        // SAFETY: [start, start + need) lies inside the
        // new chunk data area
        Ok(start as *mut u8)
    }
    // Allocate a chunk with at least `data_size` bytes of
    // data area, and initialize its header.
    fn alloc_chunk(data_size: usize) -> Result<usize, AllocError> {
        let total = core::mem::size_of::<Chunk>() + ALIGN + data_size;
        // SAFETY: total >= 1 and 8 is a power of two
        let layout = unsafe { Layout::from_size_align_unchecked(total, 8) };
        // The chunk is intentionally not zero-filled
        let ptr = NonNull::new(unsafe { std::alloc::alloc(layout) }).ok_or(AllocError)?;
        let base = align_up(ptr.as_ptr() as usize + core::mem::size_of::<Chunk>(), ALIGN);
        let cap = (ptr.as_ptr() as usize + total) - base;
        // SAFETY: [ptr, ptr + 24) is the fresh chunk header
        unsafe {
            let ch = &mut *(ptr.as_ptr() as *mut Chunk);
            ch.next = 0;
            ch.base = base;
            ch.cap = cap;
        }
        Ok(ptr.as_ptr() as usize)
    }
    // Free a chunk (header + data area).
    //
    // # Safety
    //
    // `chunk` is a chunk allocated by `alloc_chunk`, still
    // owned by the arena.
    fn free_chunk(chunk: usize) {
        // SAFETY: chunk is a live chunk in the arena list
        let ch = unsafe { &*(chunk as *const Chunk) };
        // The data area starts at `base` and the chunk
        // ends at `base + cap`, so the original allocation
        // size is `(base - chunk) + cap`
        let size = (ch.base - chunk) + ch.cap;
        // SAFETY: size >= 1 and 8 is a power of two; the
        // chunk was allocated with this size and alignment
        let layout = unsafe { Layout::from_size_align_unchecked(size, 8) };
        unsafe { std::alloc::dealloc(chunk as *mut u8, layout) };
    }
    // Number of chunks in the list (tests only)
    #[cfg(test)]
    fn chunk_count(&self) -> usize {
        let mut n = 0;
        let mut h = self.head.get();
        while h != 0 {
            // SAFETY: h is a live chunk in the arena list
            let ch = unsafe { &*(h as *const Chunk) };
            n += 1;
            h = ch.next;
        }
        n
    }
}

unsafe impl Allocator for &Arena {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        // SAFETY: the region is fresh; the caller (`Vec`)
        // initializes it before use.
        let p = unsafe { self.alloc_at(layout.size(), layout.align()) }?;
        // The region [p, p + size) is allocated for this layout;
        // the caller (`Vec`) initializes it before use.
        NonNull::new(ptr::slice_from_raw_parts_mut(p, layout.size())).ok_or(AllocError)
    }
    unsafe fn deallocate(&self, _ptr: NonNull<u8>, _layout: Layout) {
        // Reclaimed by `Arena::reset` or arena drop
    }
    // `grow` and `grow_zeroed` keep the default implementations:
    // allocate a fresh region, move the contents, abandon the
    // old one. That is safe here because the arena never frees
    // a chunk while the epoch runs, so the old region is still
    // mapped and readable when the default `grow` copies it.
    unsafe fn shrink(
        &self,
        ptr: NonNull<u8>,
        old: Layout,
        _new: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
        // Shrinking is a no-op in a bump arena:
        // the block stays valid as-is, so it is valid for
        // the whole of `old.size()` bytes.
        NonNull::new(ptr::slice_from_raw_parts_mut(ptr.as_ptr(), old.size())).ok_or(AllocError)
    }
}

#[inline]
fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alloc_fill() -> SnmpResult<()> {
        let a = Arena::default();
        let s1 = a.alloc_fill(4, |d| d.copy_from_slice(&[1, 2, 3, 4]))?;
        let s2 = a.alloc_fill(2, |d| d.copy_from_slice(&[9, 8]))?;
        assert_eq!(s1, [1, 2, 3, 4]);
        assert_eq!(s2, [9, 8]);
        Ok(())
    }

    #[test]
    fn test_vec_in_arena() {
        let a = Arena::default();
        let mut v: Vec<u64, &Arena> = Vec::with_capacity_in(4, &a);
        for i in 0..100u64 {
            v.push(i);
        }
        assert_eq!(v.len(), 100);
        assert_eq!(v[42], 42);
        assert_eq!(v[99], 99);
        // Storage alignment
        assert_eq!(v.as_ptr().align_offset(8), 0);
    }

    #[test]
    fn test_reset() {
        let a = Arena::default();
        let mut v: Vec<u8, &Arena> = Vec::new_in(&a);
        v.resize(1000, 7);
        assert!(!a.is_empty());
        a.reset();
        assert!(a.is_empty());
        // Reuse after reset
        let w: Vec<u8, &Arena> = Vec::new_in(&a);
        assert_eq!(w.len(), 0);
    }

    #[test]
    fn test_growth() {
        let a = Arena::default();
        // Force several chunk appends (80 KB > MIN_SIZE)
        let mut v: Vec<u32, &Arena> = Vec::new_in(&a);
        for i in 0..20000u32 {
            v.push(i);
        }
        assert_eq!(v.len(), 20000);
        // Data integrity across chunk boundaries: the vec grew
        // out of the initial chunk several times, so earlier
        // contents were copied out of still-live chunks
        for (x, i) in v.iter().zip(0..20000u32) {
            assert_eq!(*x, i);
        }
        assert!(a.len() >= 20000);
        assert!(a.chunk_count() >= 2);
    }

    #[test]
    fn test_multi_chunk() {
        let a = Arena::default();
        // Fill most of the first chunk, then force a second
        let s1 = a
            .alloc_fill(4000, |d| {
                d.iter_mut()
                    .enumerate()
                    .for_each(|(i, x)| *x = (i & 0xff) as u8)
            })
            .unwrap();
        assert_eq!(a.chunk_count(), 1);
        let s2 = a
            .alloc_fill(1000, |d| {
                d.iter_mut()
                    .enumerate()
                    .for_each(|(i, x)| *x = (i.wrapping_neg() & 0xff) as u8)
            })
            .unwrap();
        assert_eq!(a.chunk_count(), 2);
        // Both slices are still valid and intact after the
        // second chunk was appended
        for (x, i) in s1.iter().zip(0..4000usize) {
            assert_eq!(*x, (i & 0xff) as u8);
        }
        for (x, i) in s2.iter().zip(0..1000usize) {
            assert_eq!(*x, (i.wrapping_neg() & 0xff) as u8);
        }
        // Reset keeps exactly one chunk (the largest)
        a.reset();
        assert!(a.is_empty());
        assert_eq!(a.chunk_count(), 1);
        // And the arena is still usable
        let s3 = a.alloc_fill(8, |d| d.fill(5)).unwrap();
        assert_eq!(s3, [5; 8]);
    }
}
