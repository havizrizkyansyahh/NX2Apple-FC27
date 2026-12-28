"""The NSO rewriter's native scans: nso_scan.rs through ctypes, for patch_nso.py.

The rewriter asks a few questions about every word of a module's text, and in Python each costs a capstone call or a loop step per word. load() gives it the compiled library that DM_NSO_SCAN
names, or None: without one it scans in Python, as before, with the same result. scripts/build_ipa_from_nsp.py compiles the library (build) where rustc is installed. The library only
finds things; what is done with them stays in patch_nso.py. A scan that fails starts the rewriter again without the library, so it can cost time but never a rewrite."""
import ctypes
import os
import subprocess
import sys
from array import array

SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'nso_scan.rs')
KINDS = ('svc', 'tpidr_r', 'tpidr_w', 'tpidrro_r', 'cntpct', 'cntvct', 'ctr', 'sp_align', 'x18')   # nso_scan.rs site
NO_ARG = ('tpidr_r', 'tpidr_w', 'tpidrro_r', 'x18')


class Capstone(ctypes.Structure):   # nso_scan.rs Capstone
    _fields_ = [(n, ctypes.c_void_p) for n in ('open', 'close', 'malloc', 'free', 'disasm_iter')] + [('arch', ctypes.c_int), ('mode', ctypes.c_int), ('mnemonic', ctypes.c_size_t), ('op_str', ctypes.c_size_t)]


class Words(ctypes.Structure):   # nso_scan.rs Words
    _fields_ = [('data', ctypes.c_void_p), ('len', ctypes.c_size_t)]


class Pairs:
    """(a, b) pairs kept as 32-bit words: a long function has millions of far branches, 170 bytes each as Python tuples"""
    def __init__(self, words): self.words = words
    def __len__(self): return len(self.words) // 2
    def __iter__(self): return zip(self.words[::2], self.words[1::2])


def build(out, rustc='rustc', env=None):
    """nso_scan.rs compiled to the library out → rustc's CompletedProcess"""
    return subprocess.run([rustc, '--edition', '2021', '-C', 'opt-level=3', '--crate-type', 'cdylib', '-o', str(out), SOURCE], env=env, capture_output=True, text=True)


def restart(why):
    """the rewriter from the start, without the library"""
    print(f'native scan not used ({why}): rewriting in Python', flush=True)
    os.execve(sys.executable, [sys.executable] + sys.argv, {k: v for k, v in os.environ.items() if k != 'DM_NSO_SCAN'})


class Scan:
    def __init__(self, path, failed=restart):
        import capstone
        self.lib, self.failed, cs, ins = ctypes.CDLL(str(path)), failed, capstone._cs, capstone._cs_insn
        fn = [ctypes.cast(getattr(cs, f'cs_{n}'), ctypes.c_void_p).value for n in ('open', 'close', 'malloc', 'free', 'disasm_iter')]
        self.cs = Capstone(*fn, capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM, ins.mnemonic.offset, ins.op_str.offset)
        self.lib.nso_free.argtypes, self.lib.nso_free.restype = [Words], None
        if self.lib.nso_check(ctypes.byref(self.cs)): raise OSError('it does not read this capstone\'s instructions')

    def _call(self, name, img, *args, cs=True):
        """0 or 1 as nso_scan.rs answer says; a failed scan does not come back"""
        buf = (ctypes.c_char * len(img)).from_buffer(img) if isinstance(img, bytearray) else ctypes.c_char_p(bytes(img))
        rc = getattr(self.lib, name)(*([ctypes.byref(self.cs)] if cs else []), buf, ctypes.c_size_t(len(img)), *(ctypes.c_size_t(a) if isinstance(a, int) else a for a in args))
        if rc not in (0, 1): self.failed(name)
        return rc

    def _take(self, w):
        out = array('I')
        if w.len: out.frombytes(ctypes.string_at(w.data, 4 * w.len))
        self.lib.nso_free(w)
        return out

    def undecodable(self, img, s, e, md=None):
        n = ctypes.c_uint64()
        self._call('nso_undecodable', img, s, e, ctypes.byref(n))
        return n.value

    def sites(self, img, ranges, win):
        """({offset: (kind, argument)}, Pairs of (target, backward branch)) of patch_nso.py's linear scan"""
        kinds, back = {}, array('I')
        for lo, hi in ranges:
            s, b = Words(), Words()
            if self._call('nso_sites', img, lo, hi, win, ctypes.byref(s), ctypes.byref(b)): self.failed('a branch out of the image')
            s = self._take(s); back += self._take(b)
            for o, k, arg in zip(s[::3], s[1::3], s[2::3]): kinds[o] = (KINDS[k], None if KINDS[k] in NO_ARG else arg)
        return kinds, Pairs(back)

    def pieces(self, img, fa, fb, piece, near):
        """patch_nso.py pieces"""
        s, f = Words(), Words()
        self._call('nso_pieces', img, fa, fb, piece, near, ctypes.byref(s), ctypes.byref(f), cs=False)
        b = list(self._take(s)) + [fa + (fb - fa) // 4 * 4]
        return list(zip(b, b[1:])), Pairs(self._take(f))

    def windows(self, img, fa, fb):
        """[(start, end)] of the exclusive windows of [fa, fb) when they are all its analysis would find, else None"""
        w = Words()
        if self._call('nso_windows', img, fa, fb, ctypes.byref(w)): return None
        return list(Pairs(self._take(w)))

    def spin_heads(self, img, pairs):
        """{target: [backward branches]} of the pairs of sites(), without the targets that spin_region is bound to reject on the image as it is now"""
        w, out = Words(), {}
        self._call('nso_spin_heads', img, (ctypes.c_uint32 * len(pairs.words)).from_buffer(pairs.words) if len(pairs) else None, len(pairs.words), ctypes.byref(w), cs=False)
        for t, o in Pairs(self._take(w)): out.setdefault(t, []).append(o)
        return out


def load():
    path = os.environ.get('DM_NSO_SCAN')
    if not path: return None
    try: return Scan(path)
    except (OSError, AttributeError) as e:
        print(f'native scan not used ({e}): scanning in Python', flush=True)
        return None
