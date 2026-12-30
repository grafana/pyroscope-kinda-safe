use kindasafe::{Direct, Memory, Recovering};

fn reads_unaligned_values(memory: impl Memory) {
    let source: [u8; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    let address = source.as_ptr() as usize + 1;
    let mut copy = [0; 3];
    assert_eq!(memory.u8(address), Ok(2));
    assert_eq!(memory.u32(address), Ok(u32::from_ne_bytes([2, 3, 4, 5])));
    let expected = u64::from_ne_bytes([2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(memory.u64(address), Ok(expected));
    assert_eq!(memory.slice(&mut copy, address), Ok(()));
    assert_eq!(copy, [2, 3, 4]);
    // An empty copy does not access its source.
    assert_eq!(memory.slice(&mut [], 0), Ok(()));
}

#[test]
fn both_ways_read_the_same() {
    // SAFETY: nothing else in this test process changes the signal handlers.
    unsafe { kindasafe_init::init() }.unwrap();
    reads_unaligned_values(Recovering);
    // SAFETY: reads only an array that is alive.
    reads_unaligned_values(unsafe { Direct::new() });
}

#[test]
#[cfg(not(kindasafe_asan))]
fn recovering_fails_at_unreadable_addresses() {
    // SAFETY: nothing else in this test process changes the signal handlers.
    unsafe { kindasafe_init::init() }.unwrap();
    assert!(Recovering.u8(0).is_err());
    assert!(Recovering.u32(0).is_err());
    assert!(Recovering.u64(0).is_err());
    assert!(Recovering.slice(&mut [0; 3], 0).is_err());
}
