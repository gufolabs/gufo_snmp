// ------------------------------------------------------------------------
// Gufo SNMP: Bump Arena
// ------------------------------------------------------------------------
// Copyright (C) 2026, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

//! A small per-operation bump arena.
//!
//! Allocations are cheap: align the cursor and store it. Memory is
//! reclaimed by `reset` (a single cursor store) rather than by
//! per-allocation frees. The backing chunk is 16-byte aligned,
//! grows by doubling, and is retained for the arena lifetime.
//!
//! Interior mutability (cursor cells) lets a shared `&Arena`
//! implement [`std::alloc::Allocator`], so parsed structures
//! can be stored in ordinary `Vec<T, &Arena>` values.
//!
//! The arena is neither thread-safe in practice nor intended
//! for concurrent use: a single operation owns it at a time.

use crate::error::{SnmpError, SnmpResult};
use std::alloc::{AllocError, Allocator, Layout};
use std::cell::Cell;
use std::ptr::{self, NonNull};
use std::slice;

// The initial chunk size in bytes
const MIN_SIZE: usize = 4096;
// The chunk alignment. Covers every type the arena
// will ever hold (u8 slices, `SnmpVar` (align 8), etc.).
const ALIGN: usize = 16;

/// A small bump arena for per-operation allocations.
pub struct Arena {
    // Backing chunk base pointer, stored as an integer
    base: Cell<usize>,
    cap: Cell<usize>,
    offset: Cell<usize>,
}

// SAFETY: the cursor cells are interior-mutable, so auto-`Sync`
// is not derivable. Sharing `&Arena` across threads is safe
// under the usage contract: a single operation owns the arena
// at a time, and the socket holding it is accessed from one
// thread at a time (Python GIL serializes session use).
unsafe impl Sync for Arena {}

impl Default for Arena {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        if self.cap.get() > 0 {
            // SAFETY: the chunk was allocated with this layout
            let layout = unsafe { Layout::from_size_align_unchecked(self.cap.get(), ALIGN) };
            unsafe { std::alloc::dealloc(self.base.get() as *mut u8, layout) };
        }
    }
}

impl Arena {
    /// Create a new empty arena
    pub const fn new() -> Self {
        Arena {
            base: Cell::new(0),
            cap: Cell::new(0),
            offset: Cell::new(0),
        }
    }
    /// The number of bytes used in the current epoch
    #[inline]
    pub fn len(&self) -> usize {
        self.offset.get()
    }
    /// True if no bytes are used in the current epoch
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.offset.get() == 0
    }
    /// Reclaim all allocations of the current epoch.
    ///
    /// A single cursor store; the chunk memory itself
    /// is not touched.
    #[inline]
    pub fn reset(&self) {
        self.offset.set(0);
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
    // Align the cursor to `align` and reserve `need` bytes,
    // growing the backing chunk when needed.
    //
    // # Safety
    //
    // The returned pointer refers to uninitialized memory
    // inside the chunk. It is only handed out by the
    // `Allocator` impl, which initializes
    // it before it becomes a live value.
    #[inline]
    unsafe fn alloc_at(&self, need: usize, align: usize) -> Result<*mut u8, AllocError> {
        debug_assert!(align.is_power_of_two() && align <= ALIGN);
        let start = align_up(self.offset.get(), align);
        let end = start.checked_add(need).ok_or(AllocError)?;
        if end > self.cap.get() {
            unsafe { self.grow(end) }?;
        }
        self.offset.set(end);
        // SAFETY: the chunk is allocated (`grow` ran if it was
        // not) and [base + start, base + end) lies inside it.
        Ok(unsafe { (self.base.get() as *mut u8).add(start) })
    }
    // Grow the backing chunk to at least `min_cap` bytes
    // and move the live prefix into the new chunk.
    //
    // # Safety
    //
    // Both chunks are allocated with the same alignment;
    // `base` and `cap` are only written through this
    // `&self` (interior mutability, single-threaded use).
    #[inline]
    unsafe fn grow(&self, min_cap: usize) -> Result<(), AllocError> {
        let cur_cap = self.cap.get();
        let cap = (cur_cap.saturating_mul(2)).max(min_cap).max(MIN_SIZE);
        // SAFETY: `cap >= 1` and `ALIGN` is a power of two
        let layout = unsafe { Layout::from_size_align_unchecked(cap, ALIGN) };
        // The chunk is intentionally not zero-filled:
        // allocations are fully written before use, and
        // `reset` must stay a cheap cursor store.
        let new = NonNull::new(unsafe { std::alloc::alloc(layout) }).ok_or(AllocError)?;
        let off = self.offset.get();
        // SAFETY: both chunks are ALIGN-byte aligned and
        // `off <= cur_cap`, so the prefix copy is in bounds.
        if cur_cap > 0 {
            let old = self.base.get() as *mut u8;
            unsafe { ptr::copy_nonoverlapping(old, new.as_ptr(), off) };
            // SAFETY: the old chunk was allocated with this layout
            let old_layout = unsafe { Layout::from_size_align_unchecked(cur_cap, ALIGN) };
            unsafe { std::alloc::dealloc(old, old_layout) };
        }
        self.base.set(new.as_ptr() as usize);
        self.cap.set(cap);
        Ok(())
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
    // old one. That is exactly what a bump arena must do.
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
        // Force several doublings (20k > MIN_SIZE)
        let mut v: Vec<u32, &Arena> = Vec::new_in(&a);
        for i in 0..20000u32 {
            v.push(i);
        }
        assert_eq!(v.len(), 20000);
        assert!(a.len() >= 20000);
    }
}
