// SPDX-License-Identifier: MIT
#![no_std]
#![no_main]
mod connect;
mod counter;
#[cfg(not(feature = "partial-fixture"))]
mod lsm;
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
