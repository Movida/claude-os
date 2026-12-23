// Un noyau de rien du tout, que tests/symboles.rs compile avec la version
// figée de rustc, lie à la même adresse que le vrai, et relit : de vrais
// symboles, un vrai build-id, de vrais `Location`.
#![no_std]
#![no_main]

use core::panic::Location;
use core::sync::atomic::{AtomicU64, Ordering};

pub struct Verrou<T>(AtomicU64, T);

impl<T> Verrou<T> {
    #[inline(never)]
    pub fn prendre(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

pub static TABLE: Verrou<[u64; 7]> = Verrou(AtomicU64::new(1), [2; 7]);

/// Un endroit du code, dont l'essai retrouve la ligne dans ce fichier.
#[unsafe(no_mangle)]
static LIEU: &Location = Location::caller();

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    loop {
        TABLE.prendre();
        core::hint::black_box(&LIEU);
    }
}

#[panic_handler]
fn panique(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
