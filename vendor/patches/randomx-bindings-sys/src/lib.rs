//! Minimal FFI declarations for the RandomX C API used by `randomx-bindings`.
//!
//! Keep this crate outside the workspace lint policy: these declarations are
//! unsafe by nature, while the higher-level wrapper owns pointer lifetimes.

#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::c_void;
use std::os::raw::{c_uint, c_ulong};

/// RandomX VM/cache option flags.
pub type randomx_flags = c_uint;

/// Default RandomX configuration.
pub const randomx_flags_RANDOMX_FLAG_DEFAULT: randomx_flags = 0;
/// Allocate cache or dataset memory using large pages.
pub const randomx_flags_RANDOMX_FLAG_LARGE_PAGES: randomx_flags = 1;
/// Enable hardware-accelerated AES.
pub const randomx_flags_RANDOMX_FLAG_HARD_AES: randomx_flags = 2;
/// Use the full dataset.
pub const randomx_flags_RANDOMX_FLAG_FULL_MEM: randomx_flags = 4;
/// Enable JIT compilation.
pub const randomx_flags_RANDOMX_FLAG_JIT: randomx_flags = 8;
/// Enforce write-xor-execute for JIT pages.
pub const randomx_flags_RANDOMX_FLAG_SECURE: randomx_flags = 16;
/// Use SSSE3 for Argon2.
pub const randomx_flags_RANDOMX_FLAG_ARGON2_SSSE3: randomx_flags = 32;
/// Use AVX2 for Argon2.
pub const randomx_flags_RANDOMX_FLAG_ARGON2_AVX2: randomx_flags = 64;
/// Disable SSSE3 and AVX2 Argon2 paths.
pub const randomx_flags_RANDOMX_FLAG_ARGON2: randomx_flags = 96;

/// RandomX hash output size in bytes.
pub const RANDOMX_HASH_SIZE: u32 = 32;
/// Number of bytes in one RandomX dataset item.
pub const RANDOMX_DATASET_ITEM_SIZE: u32 = 64;

/// Opaque RandomX cache handle.
#[repr(C)]
pub struct randomx_cache {
    _private: [u8; 0],
}

/// Opaque RandomX dataset handle.
#[repr(C)]
pub struct randomx_dataset {
    _private: [u8; 0],
}

/// Opaque RandomX virtual-machine handle.
#[repr(C)]
pub struct randomx_vm {
    _private: [u8; 0],
}

unsafe extern "C" {
    /// Return the flags recommended for the current CPU and operating system.
    pub fn randomx_get_flags() -> randomx_flags;

    /// Allocate a RandomX cache using the supplied flags.
    pub fn randomx_alloc_cache(flags: randomx_flags) -> *mut randomx_cache;

    /// Initialize an allocated cache with a hashing key.
    pub fn randomx_init_cache(cache: *mut randomx_cache, key: *const c_void, keySize: usize);

    /// Release an allocated cache.
    pub fn randomx_release_cache(cache: *mut randomx_cache);

    /// Allocate a RandomX dataset using the supplied flags.
    pub fn randomx_alloc_dataset(flags: randomx_flags) -> *mut randomx_dataset;

    /// Return the number of items in the RandomX dataset.
    pub fn randomx_dataset_item_count() -> c_ulong;

    /// Initialize a contiguous range of dataset items.
    pub fn randomx_init_dataset(
        dataset: *mut randomx_dataset,
        cache: *mut randomx_cache,
        startItem: c_ulong,
        itemCount: c_ulong,
    );

    /// Return the internal memory buffer of an allocated dataset.
    pub fn randomx_get_dataset_memory(dataset: *mut randomx_dataset) -> *mut c_void;

    /// Release an allocated dataset.
    pub fn randomx_release_dataset(dataset: *mut randomx_dataset);

    /// Create a VM using either a light-mode cache or a full dataset.
    pub fn randomx_create_vm(
        flags: randomx_flags,
        cache: *mut randomx_cache,
        dataset: *mut randomx_dataset,
    ) -> *mut randomx_vm;

    /// Reinitialize a light-mode VM with another initialized cache.
    pub fn randomx_vm_set_cache(machine: *mut randomx_vm, cache: *mut randomx_cache);

    /// Reinitialize a full-memory VM with another initialized dataset.
    pub fn randomx_vm_set_dataset(machine: *mut randomx_vm, dataset: *mut randomx_dataset);

    /// Destroy a RandomX virtual machine.
    pub fn randomx_destroy_vm(machine: *mut randomx_vm);

    /// Hash one input buffer into a 32-byte output buffer.
    pub fn randomx_calculate_hash(
        machine: *mut randomx_vm,
        input: *const c_void,
        inputSize: usize,
        output: *mut c_void,
    );

    /// Begin pipelined hashing of one input.
    pub fn randomx_calculate_hash_first(
        machine: *mut randomx_vm,
        input: *const c_void,
        inputSize: usize,
    );

    /// Emit the prior pipelined hash and begin hashing the next input.
    pub fn randomx_calculate_hash_next(
        machine: *mut randomx_vm,
        nextInput: *const c_void,
        nextInputSize: usize,
        output: *mut c_void,
    );

    /// Emit the final hash from a pipelined hashing sequence.
    pub fn randomx_calculate_hash_last(machine: *mut randomx_vm, output: *mut c_void);
}
