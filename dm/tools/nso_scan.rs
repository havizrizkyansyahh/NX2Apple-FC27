// Native scans of a module's text for the NSO rewriter (patch_nso.py), which calls them through nso_scan.py.
//
// The rewriter keeps every decision: what a site is rewritten to, the jump tables, the exclusive windows, the spin waits. This library only answers the questions it has to ask about every
// word of the text, which take Python minutes on a long one: which words do not decode, which are rewrite sites, where a long function can be cut into pieces, which pieces hold nothing but
// plain sites, and which loops can be a spin wait at all. Each function gives the answer of the Python named above it (dm/tools/tests/test_nso_scan.py compares them); where it cannot be
// sure it says so, and the rewriter does that part itself.
//
// Instructions are decoded by the capstone library the rewriter has loaded (nso_scan.py passes its functions), so both sides read the same text. One file, no crates:
//   rustc --edition 2021 -C opt-level=3 --crate-type cdylib -o libnso_scan.dylib nso_scan.rs
use std::ffi::{c_char, c_int, CStr};
use std::ops::Range;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::{slice, thread};

/// capstone's functions, and where the Python binding says cs_insn holds its two strings
#[repr(C)]
pub struct Capstone {
    open: unsafe extern "C" fn(c_int, c_int, *mut usize) -> c_int,
    close: unsafe extern "C" fn(*mut usize) -> c_int,
    malloc: unsafe extern "C" fn(usize) -> *mut u8,
    free: unsafe extern "C" fn(*mut u8, usize),
    disasm_iter: unsafe extern "C" fn(usize, *mut *const u8, *mut usize, *mut u64, *mut u8) -> bool,
    arch: c_int,
    mode: c_int,
    mnemonic: usize,
    op_str: usize,
}

/// one capstone handle (without details) and its instruction buffer: each thread opens its own
struct Decoder<'a> {
    cs: &'a Capstone,
    handle: usize,
    insn: *mut u8,
}

impl<'a> Decoder<'a> {
    fn new(cs: &'a Capstone) -> Self {
        let mut handle = 0;
        // SAFETY: the function pointers are capstone's own (nso_scan.py), called as its header declares them
        let insn = unsafe {
            assert_eq!((cs.open)(cs.arch, cs.mode, &mut handle), 0, "cs_open");
            (cs.malloc)(handle)
        };
        assert!(!insn.is_null(), "cs_malloc");
        Decoder { cs, handle, insn }
    }
    /// (mnemonic, operands) of the word w at address a, or None when it is no instruction
    fn decode(&mut self, w: u32, a: usize) -> Option<(&[u8], &[u8])> {
        let code = w.to_le_bytes();
        let (mut p, mut n, mut at) = (code.as_ptr(), 4usize, a as u64);
        // SAFETY: insn is capstone's own allocation; after a successful decode both strings are NUL-terminated inside it
        unsafe {
            if !(self.cs.disasm_iter)(self.handle, &mut p, &mut n, &mut at, self.insn) {
                return None;
            }
            let text = |off: usize| CStr::from_ptr(self.insn.add(off) as *const c_char).to_bytes();
            Some((text(self.cs.mnemonic), text(self.cs.op_str)))
        }
    }
}

impl Drop for Decoder<'_> {
    fn drop(&mut self) {
        // SAFETY: both come from this handle's cs_open / cs_malloc
        unsafe {
            (self.cs.free)(self.insn, 1);
            (self.cs.close)(&mut self.handle);
        }
    }
}

fn word(img: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(img[o..o + 4].try_into().unwrap())
}

fn sext(v: u32, bits: u32) -> i64 {
    ((v << (32 - bits)) as i32 >> (32 - bits)) as i64
}

/// the displacement in bytes of a conditional direct branch: b.cond (not bc.cond), cbz / cbnz, tbz / tbnz
fn cond_branch(w: u32) -> Option<i64> {
    match w >> 24 {
        0x54 if w & 0x10 == 0 => Some(sext(w >> 5 & 0x7FFFF, 19) * 4),
        0x34 | 0x35 | 0xB4 | 0xB5 => Some(sext(w >> 5 & 0x7FFFF, 19) * 4),
        0x36 | 0x37 | 0xB6 | 0xB7 => Some(sext(w >> 5 & 0x3FFF, 14) * 4),
        _ => None,
    }
}

/// the displacement in bytes of b (bl when link)
fn jump(w: u32, link: bool) -> Option<i64> {
    (w >> 26 == if link { 0x25 } else { 0x05 }).then(|| sext(w & 0x3FFFFFF, 26) * 4)
}

/// whether the operands name x18 or w18: patch_nso.py R18, \b[xw]18\b
fn names_x18(ops: &[u8]) -> bool {
    let part = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
    ops.windows(3).enumerate().any(|(i, t)| {
        matches!(t, b"x18" | b"w18") && !(i > 0 && part(ops.get(i - 1))) && !part(ops.get(i + 3))
    })
}

/// f over 0..n in one run of indices per core; the results in order
fn by_core<T: Send>(n: usize, f: impl Fn(Range<usize>) -> T + Sync) -> Vec<T> {
    let step = n.div_ceil(thread::available_parallelism().map_or(1, |c| c.get())).max(1);
    thread::scope(|s| {
        let runs: Vec<_> = (0..n).step_by(step).map(|i| { let f = &f; s.spawn(move || f(i..(i + step).min(n))) }).collect();
        runs.into_iter().map(|r| r.join().unwrap()).collect()
    })
}

/// the number of words that start in [lo, hi)
fn words_in(lo: usize, hi: usize) -> usize {
    hi.saturating_sub(lo).div_ceil(4)
}

/// nso_code.undecodable: the words of [lo, hi) that are no instruction
fn undecodable(cs: &Capstone, img: &[u8], lo: usize, hi: usize) -> u64 {
    by_core(words_in(lo, hi), |run| {
        let mut d = Decoder::new(cs);
        run.map(|i| lo + 4 * i).filter(|&o| d.decode(word(img, o), o).is_none()).count() as u64
    }).into_iter().sum()
}

// The site kinds, in the order of nso_scan.py KINDS
const X18: u32 = 8;
/// the rewrite sites told by their encoding alone, as (kind, argument)
fn site(w: u32) -> Option<(u32, u32)> {
    if w & 0xFFE0001F == 0xD4000001 { return Some((0, w >> 5 & 0xFFFF)); }                      // svc
    match w & 0xFFFFFFE0 {
        0xD53BD040 => return Some((1, 0)),                                                      // mrs tpidr_el0
        0xD51BD040 => return Some((2, 0)),                                                      // msr tpidr_el0
        0xD53BD060 => return Some((3, 0)),                                                      // mrs tpidrro_el0
        0xD53BE020 => return Some((4, w & 31)),                                                 // mrs cntpct_el0
        0xD53BE040 => return Some((5, w & 31)),                                                 // mrs cntvct_el0
        0xD53B0020 => return Some((6, w & 31)),                                                 // mrs ctr_el0
        _ => {}
    }
    (w & 0xFFE0FFFF == 0xCB2063FF && w >> 16 & 31 != 18).then_some((7, w >> 16 & 31))           // sub sp, sp, xN
}

/// patch_nso.py's linear scan of [lo, hi), x18_words included: the sites as (offset, kind, argument) and the backward branches at most win bytes long as (target, branch).
/// None when such a branch leaves the image (words before the text that only look like code)
fn sites(cs: &Capstone, img: &[u8], lo: usize, hi: usize, win: i64) -> Option<(Vec<u32>, Vec<u32>)> {
    let parts = by_core(words_in(lo, hi), |run| {
        let (mut d, mut out, mut back) = (Decoder::new(cs), Vec::new(), Vec::new());
        for o in run.map(|i| lo + 4 * i) {
            let w = word(img, o);
            if let Some(off) = cond_branch(w).or_else(|| jump(w, false)) {
                if off < 0 && off >= -win {
                    back.extend([u32::try_from(o as i64 + off).ok()?, o as u32]);
                }
            }
            if let Some((kind, arg)) = site(w) {
                out.extend([o as u32, kind, arg]);
            } else if o + 4 <= hi && d.decode(w, o).is_some_and(|(_, ops)| names_x18(ops)) {
                out.extend([o as u32, X18, 0]);
            }
        }
        Some((out, back))
    });
    let (mut out, mut back) = (Vec::new(), Vec::new());
    for p in parts {
        let (s, b) = p?;
        out.extend(s);
        back.extend(b);
    }
    Some((out, back))
}

/// patch_nso.py pieces: the starts of the pieces of the function [fa, fb), and its far b / bl as (site, target). A target before the image is no address the rewriter asks about: left out
fn pieces(img: &[u8], fa: usize, fb: usize, piece: usize, near: i64) -> (Vec<u32>, Vec<u32>) {
    let n = (fb - fa) / 4;
    let (mut cross, mut far) = (vec![0i32; n + 2], Vec::new());
    for i in 0..n {
        let w = word(img, fa + 4 * i);
        let off = match (cond_branch(w), jump(w, false), jump(w, true)) {
            (Some(d), _, _) => d,
            (_, Some(d), _) if d.abs() <= near => d,
            (_, Some(d), _) | (_, _, Some(d)) => {
                if let Ok(to) = u32::try_from((fa + 4 * i) as i64 + d) { far.extend([(fa + 4 * i) as u32, to]); }
                continue;
            }
            _ => continue,
        };
        let (i, to, n) = (i as i64, i as i64 + off / 4, n as i64);
        cross[(i.min(to).max(-1) + 1) as usize] += 1;   // the branch crosses the cut before instruction k when lo < k <= hi
        cross[(i.max(to).min(n) + 1) as usize] -= 1;
    }
    let (mut cand, mut c) = (Vec::new(), 0);
    for k in 0..n {
        c += cross[k];
        if k > 0 && c == 0 {   // after ret / br / b, nothing crossing
            let x = word(img, fa + 4 * (k - 1));
            if matches!(x & 0xFFFFFC1F, 0xD65F0000 | 0xD61F0000) || x >> 26 == 0x05 { cand.push(k); }
        }
    }
    let (mut starts, mut s) = (vec![fa as u32], 0);
    while s + piece / 4 < n {
        let mut j = cand.partition_point(|&k| k <= s + piece / 4);
        if j > 0 && cand[j - 1] > s { j -= 1; }
        if j >= cand.len() { break; }
        s = cand[j];
        starts.push((fa + 4 * s) as u32);
    }
    (starts, far)
}

/// patch_nso.py find_windows on [fa, fb), as (start, end), when that is all there is to know about the piece: None when it holds a br x18, a window with a word that does not decode, or a
/// branch into the middle of a window, which the rewriter analyses itself
fn windows(cs: &Capstone, img: &[u8], fa: usize, fb: usize) -> Option<Vec<u32>> {
    const BR_X18: u32 = 0xD61F0240;
    let words = |a: usize| (a..fb).step_by(4).take_while(|o| o + 4 <= fb).map(|o| (o, word(img, o)));
    if words(fa).any(|(_, w)| w == BR_X18) { return None; }
    let exclusive = |w: u32| w & 0x3F000000 == 0x08000000;   // the load / store exclusive group: the only words that can be one of the mnemonics below
    let load = |m: &[u8]| matches!(m, b"ldxr" | b"ldaxr" | b"ldxp" | b"ldaxp" | b"ldxrb" | b"ldaxrb" | b"ldxrh" | b"ldaxrh");
    let store = |m: &[u8]| matches!(m, b"stxr" | b"stlxr" | b"stxp" | b"stlxp" | b"stxrb" | b"stlxrb" | b"stxrh" | b"stlxrh");
    let (mut d, mut out) = (Decoder::new(cs), Vec::new());
    for (o, w) in words(fa) {
        if !exclusive(w) || !d.decode(w, o).is_some_and(|(m, _)| load(m)) { continue; }
        let (mut x18, mut seen, mut end, mut gap) = (false, 0, None, false);
        for (a, w) in words(o) {
            let Some((m, ops)) = d.decode(w, a) else { gap = true; continue };   // the rewriter's list leaves such a word out
            if end.is_some() {   // the instruction after the store belongs to the window when it is the retry branch
                if matches!(m, b"cbz" | b"cbnz") { x18 |= names_x18(ops); end = Some(a + 4); }
                break;
            }
            if seen >= 16 || seen > 0 && load(m) { break; }
            x18 |= names_x18(ops);
            if store(m) { end = Some(a + 4); }
            seen += 1;
        }
        let Some(end) = end else { continue };
        if !x18 { continue; }
        if gap { return None; }
        out.extend([o as u32, end as u32]);
    }
    let inside = |t: i64| out.chunks(2).any(|w| (w[0] as i64) < t && t < w[1] as i64);
    let into = |(o, w): (usize, u32)| cond_branch(w).or_else(|| jump(w, false)).or_else(|| jump(w, true)).is_some_and(|d| inside(o as i64 + d));
    if !out.is_empty() && words(fa).any(into) { return None; }
    Some(out)
}

/// whether a back-edge to t can be reached from t, within [t, hi], without passing a word at which stop(address, word) holds. A store-exclusive leads only past the cbnz that retries it: the full
/// check takes one as part of a whole sequence (spin_rmw, spin_lock), which goes on after that branch, and drops every other path through it
fn returns(img: &[u8], t: usize, hi: usize, mut stop: impl FnMut(usize, u32) -> bool) -> bool {
    let (mut seen, mut todo) = (vec![false; (hi - t) / 4 + 1], vec![t as i64]);
    while let Some(a) = todo.pop() {
        if a < t as i64 || a > hi as i64 || std::mem::replace(&mut seen[(a as usize - t) / 4], true) { continue; }
        let w = word(img, a as usize);
        if stop(a as usize, w) { continue; }
        // as in patch_nso.py, 0x54 is taken whatever its bit 4 says
        let succ = match (jump(w, false), cond_branch(if w >> 24 == 0x54 { w & !0x10 } else { w })) {
            (Some(d), _) => [Some(a + d), None],
            (_, Some(d)) => [Some(a + d), Some(a + 4)],
            _ if w & 0x3FC00000 == 0x08000000 => [(word(img, a as usize + 4) >> 24 == 0x35).then_some(a + 8), None],
            _ => [Some(a + 4), None],
        };
        if succ.contains(&Some(t as i64)) { return true; }
        todo.extend(succ.into_iter().flatten());
    }
    false
}

/// patch_nso.py SPIN_STOP, as spin_quick reads it: the words that end every path through them
fn ends_path(w: u32) -> bool {
    const STOP: [(u32, u32); 12] = [(0xFC000000, 0x94000000), (0xFE000000, 0xD6000000), (0xFF000000, 0xD4000000), (0x3FC00000, 0x39000000), (0x3FC00000, 0x3D000000), (0x3FC00000, 0x3D800000),
        (0x3FE00000, 0x38000000), (0x3FE00C00, 0x38200800), (0x3FE00000, 0x3C000000), (0x3FE00000, 0x3C800000), (0x3A400000, 0x28000000), (0x3F200C00, 0x38200000)];
    // str / strb / strh (immediate, unscaled) may store the same on every pass
    let same = matches!(w & 0xBFC00000, 0xB9000000 | 0x39000000 | 0x79000000) || matches!(w & 0xBFE00C00, 0xB8000000 | 0x38000000 | 0x78000000);
    !same && STOP.iter().any(|&(m, v)| w & m == v)
}

/// the general register that w reads and writes, for the plain ways a loop advances: add / sub to the register itself, a load through a register into itself, a load that moves its base
fn advanced(w: u32) -> Option<u32> {
    let (d, n, m) = (w & 31, w >> 5 & 31, w >> 16 & 31);
    let load = w >> 22 & 3 != 0 && w >> 30 != 3 || w >> 22 & 3 == 1;   // not a store, nor the prefetch that shares the 64-bit loads' encoding
    let from_n = w & 0x1F800000 == 0x11000000 || load && (w & 0x3F000000 == 0x39000000 || w & 0x3F200C00 == 0x38000000);
    let from_nm = w & 0x1F000000 == 0x0B000000;
    let moves = load && matches!(w & 0x3F200C00, 0x38000400 | 0x38000C00) || matches!(w & 0x3FC00000, 0x28C00000 | 0x29C00000);
    let r = if moves { n } else if (from_n || from_nm) && d == n || from_nm && d == m { d } else { return None };
    (r != 31).then_some(r)
}

/// whether w can write the general register r: by its first field, or in the load / store group (but for the forms with an offset and no writeback) by any other, as the base a load moves or
/// the second register of a pair. A system instruction can write one without naming it (pacia1716), so each counts
fn may_write(w: u32, r: u32) -> bool {
    let offset = w & 0x3B000000 == 0x39000000 || matches!(w & 0x3B200C00, 0x38000000 | 0x38200800);
    w & 31 == r || w >> 24 == 0xD5 || w & 0x0A000000 == 0x08000000 && !offset && [5, 10, 16].iter().any(|p| w >> p & 31 == r)
}

/// a register that is read and then written on every pass from t back to it: a counter, a cursor or a list pointer. The full check (spin_region) then finds it live at t and written in the
/// region, whatever the region is, and rejects the head. Told without that check: every way back to t passes the word at u that advances the register, and no word on the way to u can have
/// written it before
fn advances(img: &[u8], t: usize, hi: usize) -> bool {
    (t..=hi).step_by(4).filter_map(|u| advanced(word(img, u)).map(|r| (u, r))).any(|(u, r)| {
        let mut written = false;
        let around = returns(img, t, hi, |a, w| {
            if a == u || ends_path(w) { return true; }
            written |= may_write(w, r);
            false
        });
        !around && !written
    })
}

/// the (target, branch) pairs of the scan, sorted, whose target patch_nso.py spin_region has to look at: those that pass its spin_quick on the image as it is now and advance no register.
/// Each head left out is one it rejects
fn spin_heads(img: &[u8], pairs: &[u32]) -> Vec<u32> {
    let mut p: Vec<[u32; 2]> = pairs.chunks_exact(2).map(|c| [c[0], c[1]]).collect();
    p.sort_unstable();
    let heads: Vec<&[[u32; 2]]> = p.chunk_by(|a, b| a[0] == b[0]).collect();
    by_core(heads.len(), |run| {
        heads[run].iter().filter(|g| { let (t, hi) = (g[0][0] as usize, g[g.len() - 1][1] as usize); returns(img, t, hi, |_, w| ends_path(w)) && !advances(img, t, hi) }).flat_map(|g| g.concat()).collect::<Vec<u32>>()
    }).concat()
}

/// a list handed to nso_scan.py, which copies it and gives it back to nso_free
#[repr(C)]
pub struct Words {
    data: *mut u32,
    len: usize,
}

impl Words {
    fn give(v: Vec<u32>) -> Words {
        let b = Box::leak(v.into_boxed_slice());
        Words { data: b.as_mut_ptr(), len: b.len() }
    }
}

/// 0 = done, 1 = the rewriter has to do this part itself, 2 = the scan failed (its panic message is on stderr)
fn answer(f: impl FnOnce() -> bool) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(done) => !done as c_int,
        Err(_) => 2,
    }
}

// SAFETY, for every function below: nso_scan.py passes the image's buffer with its length, a Capstone it filled in, and out pointers to its own variables, all of which outlive the call

/// whether this library reads capstone's instructions correctly: a word that names x18, one that does not and one that is no instruction
#[no_mangle]
pub unsafe extern "C" fn nso_check(cs: *const Capstone) -> c_int {
    answer(|| {
        let mut d = Decoder::new(&*cs);
        d.decode(0xAA0003F2, 0) == Some((&b"mov"[..], &b"x18, x0"[..])) && d.decode(0xD503201F, 0) == Some((&b"nop"[..], &b""[..])) && d.decode(0xE7FFDEFE, 0).is_none()
    })
}

#[no_mangle]
pub unsafe extern "C" fn nso_undecodable(cs: *const Capstone, img: *const u8, len: usize, lo: usize, hi: usize, count: *mut u64) -> c_int {
    answer(|| { *count = undecodable(&*cs, slice::from_raw_parts(img, len), lo, hi); true })
}

#[no_mangle]
pub unsafe extern "C" fn nso_sites(cs: *const Capstone, img: *const u8, len: usize, lo: usize, hi: usize, win: usize, out: *mut Words, back: *mut Words) -> c_int {
    answer(|| match sites(&*cs, slice::from_raw_parts(img, len), lo, hi, win as i64) {
        Some((s, b)) => { *out = Words::give(s); *back = Words::give(b); true }
        None => false,
    })
}

#[no_mangle]
pub unsafe extern "C" fn nso_pieces(img: *const u8, len: usize, fa: usize, fb: usize, piece: usize, near: usize, starts: *mut Words, far: *mut Words) -> c_int {
    answer(|| { let (s, f) = pieces(slice::from_raw_parts(img, len), fa, fb, piece, near as i64); *starts = Words::give(s); *far = Words::give(f); true })
}

#[no_mangle]
pub unsafe extern "C" fn nso_windows(cs: *const Capstone, img: *const u8, len: usize, fa: usize, fb: usize, out: *mut Words) -> c_int {
    answer(|| match windows(&*cs, slice::from_raw_parts(img, len), fa, fb) {
        Some(w) => { *out = Words::give(w); true }
        None => false,
    })
}

#[no_mangle]
pub unsafe extern "C" fn nso_spin_heads(img: *const u8, len: usize, pairs: *const u32, n: usize, out: *mut Words) -> c_int {
    answer(|| { *out = Words::give(spin_heads(slice::from_raw_parts(img, len), slice::from_raw_parts(pairs, n))); true })
}

#[no_mangle]
pub unsafe extern "C" fn nso_free(w: Words) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(w.data, w.len)));
}
