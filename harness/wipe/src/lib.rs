// SPDX-License-Identifier: MIT OR Apache-2.0

//! An allocator that looks for a secret in every block as it is freed.
//!
//! A type that zeroizes on drop says nothing about the copies made on the way to it: a `Vec`
//! that grew, a plaintext handed on in a plain buffer. This finds them: while [`watch`] runs,
//! a block that still holds the secret when it goes back to the allocator is counted.
//!
//! It sees the heap only, not copies left on the stack. One can still reach the heap: a value
//! moved into a box takes along whatever its unused bytes held, such as those of an enum's
//! smaller variant, and safe code can neither see nor wipe them.
//!
//! janus is built here as a program that ships a TPM builds it, without the `test-hooks`
//! feature, so this is also where that build is seen to leave a platform no way to skip the
//! self-tests:
//!
//! ```compile_fail,E0432
//! use janus::SelfTests;
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// The allocator a test binary installs with `#[global_allocator]`.
pub struct Watching;

thread_local! {
    /// The secret looked for on this thread, and what was found.
    static SECRET: Cell<&'static [u8]> = const { Cell::new(&[]) };
    static FOUND: Cell<Found> = const { Cell::new(Found { blocks: 0, last_size: 0 }) };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Found {
    blocks: usize,
    last_size: usize,
}

// SAFETY: every call goes to `System` with the caller's own arguments. `alloc` gives zeroed
// memory, which any caller may take, so a block is initialized in full when it is read.
// `realloc` is the trait's own, which allocates, copies and frees through these two.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let secret = SECRET.get();
        if !secret.is_empty() {
            // SAFETY: the block is the caller's until this returns, `layout.size()` bytes long,
            // and was zeroed when it was allocated.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(secret.len()).any(|w| w == secret) {
                let Found { blocks, .. } = FOUND.get();
                FOUND.set(Found { blocks: blocks + 1, last_size: layout.size() });
            }
        }
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Runs `f`, which must free no block that holds `secret`. What `f` returns is freed after
/// the watch ends, so a response in the clear may be returned.
#[track_caller]
pub fn watch<T>(what: &str, secret: &'static [u8], f: impl FnOnce() -> T) -> T {
    FOUND.set(Found { blocks: 0, last_size: 0 });
    SECRET.set(secret);
    let t = f();
    SECRET.set(&[]);
    let found = FOUND.get();
    assert_eq!(
        found.blocks, 0,
        "{what} freed {} block(s) that held the secret, the last of {} bytes",
        found.blocks, found.last_size
    );
    t
}
