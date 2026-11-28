use randomx_bindings_sys::*;
use std::os::raw::c_ulong;
use std::thread;

use crate::cache::*;
use crate::error::*;
use crate::flags::*;

pub struct RandomxDataset {
    pub(crate) dataset: *mut randomx_dataset,
}

impl RandomxDataset {
    pub fn new(flags: RandomxFlags, key: &[u8], num_threads: u8) -> Result<Self, RandomxError> {
        if num_threads == 0 {
            return Err(RandomxError::DatasetAllocError);
        }

        let cache = RandomxCache::new(flags, key)?;
        Self::from_cache(flags, &cache, num_threads)
    }

    /// Builds a complete dataset from an already initialized, shared cache.
    ///
    /// Initialization workers write disjoint item ranges. All workers are
    /// joined before the dataset is returned or released, including when
    /// spawning or joining a worker fails. The cache may be released once this
    /// method returns; the completed dataset no longer borrows it.
    pub fn from_cache(
        flags: RandomxFlags,
        cache: &RandomxCache,
        num_threads: u8,
    ) -> Result<Self, RandomxError> {
        if num_threads == 0 {
            return Err(RandomxError::DatasetAllocError);
        }

        let dataset = unsafe { randomx_alloc_dataset(flags.bits()) };

        if dataset.is_null() {
            return Err(RandomxError::DatasetAllocError);
        }

        let dataset = RandomxDataset { dataset };
        let count = unsafe { randomx_dataset_item_count() };
        let ranges = item_ranges(count, num_threads);

        if ranges.is_empty() {
            return Err(RandomxError::DatasetAllocError);
        }
        if ranges.len() == 1 {
            initialize_range(&dataset, cache, 0, count);
        } else {
            thread::scope(|scope| {
                let mut handles = Vec::with_capacity(ranges.len());
                let mut failed = false;
                let dataset_ref = &dataset;
                for (start, count) in ranges {
                    match thread::Builder::new().spawn_scoped(scope, move || {
                        initialize_range(dataset_ref, cache, start, count);
                    }) {
                        Ok(handle) => handles.push(handle),
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                // Do not short-circuit: every writer must finish before the
                // dataset is dropped on an error or published to hashing VMs.
                for handle in handles {
                    if handle.join().is_err() {
                        failed = true;
                    }
                }
                if failed {
                    Err(RandomxError::DatasetAllocError)
                } else {
                    Ok(())
                }
            })?;
        }

        Ok(dataset)
    }
}

fn item_ranges(count: c_ulong, num_threads: u8) -> Vec<(c_ulong, c_ulong)> {
    let workers = c_ulong::from(num_threads).min(count);
    if workers == 0 {
        return Vec::new();
    }
    let size = count / workers;
    let remainder = count % workers;
    (0..workers)
        .map(|index| {
            let last = index == workers - 1;
            (index * size, size + if last { remainder } else { 0 })
        })
        .collect()
}

fn initialize_range(
    dataset: &RandomxDataset,
    cache: &RandomxCache,
    start: c_ulong,
    count: c_ulong,
) {
    // Only called during construction, with ranges covering the dataset once
    // and no VMs able to read it until all initialization workers are joined.
    unsafe { randomx_init_dataset(dataset.dataset, cache.cache, start, count) }
}

impl Drop for RandomxDataset {
    fn drop(&mut self) {
        unsafe { randomx_release_dataset(self.dataset) }
    }
}

unsafe impl Send for RandomxDataset {}

unsafe impl Sync for RandomxDataset {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialization_ranges_cover_every_item_once() {
        for count in [0, 1, 2, 7, 16, c_ulong::MAX] {
            for threads in [0, 1, 2, 3, u8::MAX] {
                let ranges = item_ranges(count, threads);
                if count == 0 || threads == 0 {
                    assert!(ranges.is_empty());
                    continue;
                }
                assert!(ranges.len() <= usize::from(threads));
                let mut next = 0;
                for (start, size) in ranges {
                    assert_eq!(start, next, "no gaps or overlapping writes");
                    assert!(size > 0, "do not spawn empty initialization jobs");
                    next = next.checked_add(size).unwrap();
                }
                assert_eq!(next, count, "all dataset items must be initialized");
            }
        }
    }

    #[test]
    fn zero_initialization_threads_return_an_error() {
        assert!(matches!(
            RandomxDataset::new(RandomxFlags::default(), b"unused", 0),
            Err(RandomxError::DatasetAllocError)
        ));
    }
}
