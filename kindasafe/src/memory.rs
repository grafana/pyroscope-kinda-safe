//! [`Memory`] and its implementations.

use crate::ReadMemError;

/// A way to read memory that code can be generic over. The reads form no reference to the memory,
/// and addresses may be unaligned.
///
/// The reads are safe functions. What they rely on is documented at each implementation.
pub trait Memory: Copy {
    fn u8(self, address: usize) -> Result<u8, ReadMemError>;

    fn u32(self, address: usize) -> Result<u32, ReadMemError>;

    fn u64(self, address: usize) -> Result<u64, ReadMemError>;

    /// Fills `buffer`.
    fn slice(self, buffer: &mut [u8], address: usize) -> Result<(), ReadMemError>;
}

/// Reads any address and fails if it is unreadable, for memory that may be gone or changing.
///
/// Relies on the requirements of [`u8()`](crate::u8()), [`u32()`](crate::u32()),
/// [`u64()`](crate::u64()) and [`slice()`](crate::slice()), which it calls.
#[derive(Clone, Copy)]
pub struct Recovering;

impl Memory for Recovering {
    #[inline(always)]
    fn u8(self, address: usize) -> Result<u8, ReadMemError> {
        crate::u8(address as u64)
    }

    #[inline(always)]
    fn u32(self, address: usize) -> Result<u32, ReadMemError> {
        crate::u32(address as u64)
    }

    #[inline(always)]
    fn u64(self, address: usize) -> Result<u64, ReadMemError> {
        crate::u64(address as u64)
    }

    #[inline(always)]
    fn slice(self, buffer: &mut [u8], address: usize) -> Result<(), ReadMemError> {
        crate::slice(buffer, address as u64)
    }
}

/// Plain loads that never fail, for memory that is known to be readable. They need no recovery
/// handlers.
#[derive(Clone, Copy)]
pub struct Direct(());

impl Direct {
    /// # Safety
    /// Everything read through this value and its copies must be initialized memory that nothing
    /// writes, frees or borrows exclusively during the read.
    #[inline(always)]
    pub unsafe fn new() -> Self {
        Self(())
    }
}

// SAFETY of the loads: whoever called `Direct::new` answers for the addresses.
impl Memory for Direct {
    #[inline(always)]
    fn u8(self, address: usize) -> Result<u8, ReadMemError> {
        // SAFETY: as above.
        Ok(unsafe { (address as *const u8).read() })
    }

    #[inline(always)]
    fn u32(self, address: usize) -> Result<u32, ReadMemError> {
        // SAFETY: as above.
        Ok(unsafe { (address as *const u32).read_unaligned() })
    }

    #[inline(always)]
    fn u64(self, address: usize) -> Result<u64, ReadMemError> {
        // SAFETY: as above.
        Ok(unsafe { (address as *const u64).read_unaligned() })
    }

    #[inline(always)]
    fn slice(self, buffer: &mut [u8], address: usize) -> Result<(), ReadMemError> {
        // SAFETY: as above. `buffer` is an exclusive borrow, so it does not overlap the source.
        unsafe {
            (address as *const u8).copy_to_nonoverlapping(buffer.as_mut_ptr(), buffer.len());
        }
        Ok(())
    }
}
