//! Shift NOC RAN — compute core (Rust -> WebAssembly).
//! Build:  rustc --target wasm32-unknown-unknown -O --crate-type cdylib core/lib.rs -o core/shift_core.wasm
//! Tidak memakai wasm-bindgen: murni `extern "C"` dengan memori linear bersama.
//!
//! Matriks jadwal: np * nd byte (row-major, orang x hari). Tiap byte = bitmask kode shift:
//!   NBH=1  S1=2  W1=4  S2=8  W2=16  S3=32  ODM=64  OFF=128   (kode gabungan "W1+W2" = 4|16)

#![cfg_attr(target_arch = "wasm32", no_std)]

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Jam nominal tiap bit shift: NBH 9, S1 8, W1 12, S2 8, W2 12, S3 9, ODM 0, OFF 0
const HOURS: [u32; 8] = [9, 8, 12, 8, 12, 9, 0, 0];
/// Bit yang dihitung sebagai hari kerja (semua kecuali ODM & OFF)
const WORK_MASK: u8 = 0b0011_1111;

// ---- alokasi sederhana untuk JS ----
static mut HEAP: [u8; 1 << 16] = [0; 1 << 16]; // 64 KiB: cukup untuk 100 orang x 60 hari
static mut TOP: usize = 0;

#[no_mangle]
pub extern "C" fn reset() {
    unsafe { TOP = 0 }
}

#[no_mangle]
pub extern "C" fn alloc(n: usize) -> *mut u8 {
    unsafe {
        let n = (n + 7) & !7;
        if TOP + n > (*core::ptr::addr_of!(HEAP)).len() {
            return core::ptr::null_mut();
        }
        let p = (core::ptr::addr_of_mut!(HEAP) as *mut u8).add(TOP);
        TOP += n;
        p
    }
}

/// Hitung per hari: out[day*8 + bit] = jumlah orang pada bit tsb. (u32)
#[no_mangle]
pub unsafe extern "C" fn day_counts(m: *const u8, np: usize, nd: usize, out: *mut u32) {
    for d in 0..nd {
        let mut c = [0u32; 8];
        for p in 0..np {
            let v = *m.add(p * nd + d);
            for b in 0..8 {
                c[b] += ((v >> b) & 1) as u32;
            }
        }
        for b in 0..8 {
            *out.add(d * 8 + b) = c[b];
        }
    }
}

/// Statistik per orang, 11 u32 per orang:
/// [0..8) jumlah tiap bit, [8] hari kerja, [9] total jam, [10] shift di hari libur/weekend (hol[d] != 0)
#[no_mangle]
pub unsafe extern "C" fn person_stats(m: *const u8, np: usize, nd: usize, hol: *const u8, out: *mut u32) {
    for p in 0..np {
        let mut c = [0u32; 8];
        let (mut work, mut hours, mut holw) = (0u32, 0u32, 0u32);
        for d in 0..nd {
            let v = *m.add(p * nd + d);
            for b in 0..8 {
                if (v >> b) & 1 == 1 {
                    c[b] += 1;
                    hours += HOURS[b];
                }
            }
            if v & WORK_MASK != 0 {
                work += 1;
                if *hol.add(d) != 0 {
                    holw += 1;
                }
            }
        }
        let o = out.add(p * 11);
        for b in 0..8 {
            *o.add(b) = c[b];
        }
        *o.add(8) = work;
        *o.add(9) = hours;
        *o.add(10) = holw;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_and_stats() {
        // 2 orang x 3 hari: A: W1, W1|W2, 0 ; B: NBH, 0, S2
        let m: [u8; 6] = [4, 4 | 16, 0, 1, 0, 8];
        let hol: [u8; 3] = [0, 1, 0];
        let mut dc = [0u32; 24];
        let mut ps = [0u32; 22];
        unsafe {
            day_counts(m.as_ptr(), 2, 3, dc.as_mut_ptr());
            person_stats(m.as_ptr(), 2, 3, hol.as_ptr(), ps.as_mut_ptr());
        }
        assert_eq!(dc[2], 1); // hari0 W1 = 1
        assert_eq!(dc[0], 1); // hari0 NBH = 1
        assert_eq!(dc[8 + 2], 1); // hari1 W1
        assert_eq!(dc[8 + 4], 1); // hari1 W2
        assert_eq!(ps[8], 2); // A hari kerja
        assert_eq!(ps[9], 12 + 12 + 12); // A jam
        assert_eq!(ps[10], 1); // A kerja di hari libur
        assert_eq!(ps[11 + 8], 2); // B hari kerja
        assert_eq!(ps[11 + 9], 9 + 8);
    }
}
