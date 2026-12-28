"""The rewriter's native scans (dm/tools/nso_scan.rs) against the Python they stand in for (patch_nso.py, nso_code.py), on random and hand-picked AArch64 words. No game files; needs rustc."""
import ast
import bisect
from pathlib import Path
import random
import re
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

TOOLS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TOOLS), str(TOOLS / 'tests')]
import nso_code   # noqa: E402
import nso_scan   # noqa: E402
from test_spin_waits import POLL   # noqa: E402

# patch_nso.py is a command-line program whose top level loads and rewrites an image: compile only the scans and their constants
tree = ast.parse((TOOLS / 'patch_nso.py').read_text())
FUNCS = {'has18', 'find_windows', 'x18_words', 'disasm_fn', 'pieces', 'spin_ins', 'spin_norm', 'spin_rw', 'spin_kind', 'spin_rmw', 'spin_lock', 'spin_store', 'spin_quick', 'spin_region', 'spin_region1'}
CONSTS = {'EXCL_LD', 'EXCL_ST', 'R18', 'SPIN_WIN', 'SPIN_PATHS', 'SPIN_STEPS', 'SPIN_STORES', 'SPIN_LSE', 'SPIN_BAD', 'SPIN_STOP'}


def names(node):
    return {e.id for t in node.targets for e in ast.walk(t) if isinstance(e, ast.Name)} if isinstance(node, ast.Assign) else set()


defs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in FUNCS or isinstance(n, ast.ClassDef) and n.name == 'SpinNo' or names(n) & CONSTS]
loop = [n for n in tree.body if isinstance(n, ast.For) and any(isinstance(x, ast.Name) and x.id == 'SPIN_TOPS' for x in ast.walk(n))]   # the linear scan
assert len(loop) == 1

NOP, UDF, RET, BR18 = 0xD503201F, 0, 0xD65F03C0, 0xD61F0240
LDXR, LDXR18, STXR, STXR18 = 0x885F7C20, 0x885F7C32, 0x88037C20, 0x88127C20   # ldxr w0 / w18,[x1]; stxr w3 / w18,w0,[x1]
MOV18, ADDS, LDR = 0xAA0003F2, 0x31000400, 0xB9400020


def b(off): return 0x14000000 | off & 0x3FFFFFF
def bl(off): return 0x94000000 | off & 0x3FFFFFF
def bcond(off): return 0x54000001 | (off & 0x7FFFF) << 5
def cbnz(off, r=3): return 0x35000000 | (off & 0x7FFFF) << 5 | r
def tbz(off): return 0x36000000 | (off & 0x3FFF) << 5


class Scans(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which('rustc'): raise unittest.SkipTest('rustc is not installed')
        cls.dir = tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.dir.cleanup)
        lib = Path(cls.dir.name) / 'libnso_scan.dylib'
        r = nso_scan.build(lib)
        assert r.returncode == 0, r.stderr
        def failed(why): raise AssertionError(f'native scan failed: {why}')
        cls.native = nso_scan.Scan(lib, failed)

    def scope(self, words):
        """patch_nso.py's scans over an image made of words, and a margin after it that branches can read"""
        img = bytearray(struct.pack(f'<{len(words)}I', *words) + struct.pack('<I', NOP) * 256)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
        s = {'re': re, 'struct': struct, 'bisect': bisect, 'IMG': img, 'md': md, 'md_lite': Cs(CS_ARCH_ARM64, CS_MODE_ARM), 'PIECE': 0x40, 'PIECE_B': 0x20,
             'ARM64_OP_IMM': ARM64_OP_IMM, 'ARM64_OP_MEM': ARM64_OP_MEM, 'ARM64_OP_REG': ARM64_OP_REG, 'spin_dec': {}, 'DATA_BLOCKS': [], 'spin_touched': set()}
        exec(compile(ast.Module(body=defs, type_ignores=[]), 'patch_nso.py', 'exec'), s)
        return s

    def scan(self, s, ranges):
        s.update(CODE_RANGES=ranges, NATIVE=None, kinds={}, spin_cand={}, x18=set().union(*(s['x18_words'](lo, hi) for lo, hi in ranges)))
        exec(compile(ast.Module(body=loop, type_ignores=[]), 'patch_nso.py', 'exec'), s)
        return s['kinds'], s['spin_cand']

    def words(self, r, n):
        """n words: any value, the registers' system and stack forms, and branches near and far"""
        near = lambda: r.randint(-140, 140)
        pick = [lambda: r.getrandbits(32), lambda: r.getrandbits(32), lambda: NOP, lambda: MOV18, lambda: LDR | r.getrandbits(5), lambda: 0xAA0003E0 | r.getrandbits(5) << 16 | r.getrandbits(5),
                lambda: 0xD4000001 | r.getrandbits(16) << 5, lambda: 0xCB2063FF | r.randint(16, 20) << 16,
                lambda: r.choice((0xD53BD040, 0xD51BD040, 0xD53BD060, 0xD53BE020, 0xD53BE040, 0xD53B0020)) | r.getrandbits(5),
                lambda: b(near()), lambda: bcond(near()), lambda: cbnz(near(), r.getrandbits(5)), lambda: tbz(near()) | r.getrandbits(5), lambda: b(r.getrandbits(26)), lambda: bl(r.getrandbits(26))]
        return [NOP] * 140 + [r.choice(pick)() for _ in range(n)]   # no backward branch leaves the image

    def test_undecodable_words(self):
        r = random.Random(1)
        s = self.scope([r.getrandbits(32) for _ in range(6000)])
        for lo, hi in ((0, 24000), (400, 404), (404, 404), (1000, 23000)):
            self.assertEqual(self.native.undecodable(s['IMG'], lo, hi), nso_code.undecodable(s['IMG'], lo, hi, s['md']))

    def test_sites_and_backward_branches(self):
        for seed in range(8):
            w = self.words(random.Random(seed), 4000); s = self.scope(w); end = 4 * len(w)
            for ranges in ([(0, end)], [(560, 4000), (4800, end - 2)]):   # a text that does not end on a word
                kinds, cand = self.scan(s, ranges)
                got, pairs = self.native.sites(s['IMG'], ranges, s['SPIN_WIN'])
                self.assertEqual(got, kinds)
                self.assertGreater({k for k, _ in kinds.values()}, {'x18', 'svc', 'sp_align', 'ctr'})
                by = {}
                for t, o in pairs: by.setdefault(t, []).append(o)
                self.assertEqual(by, cand)

    def test_a_backward_branch_out_of_the_image_is_left_to_the_rewriter(self):
        with self.assertRaisesRegex(AssertionError, 'out of the image'):
            self.native.sites(self.scope([NOP, b(-2)])['IMG'], [(0, 8)], 512)

    def test_pieces(self):
        for seed in range(40):
            r = random.Random(seed)
            w = [r.choice((lambda: NOP, lambda: NOP, lambda: RET, lambda: BR18, lambda: b(r.randint(-60, 60)), lambda: bcond(r.randint(-6, 6)), lambda: cbnz(r.randint(-6, 6)),
                           lambda: tbz(r.randint(-6, 6)), lambda: bl(r.randint(-9999, 9999))))() for _ in range(r.randint(20, 700))]
            s = self.scope(w); fa, fb = 4 * r.randint(0, 9), 4 * len(w) - r.randint(0, 3)
            want, far = s['pieces'](fa, fb)
            got, gfar = self.native.pieces(s['IMG'], fa, fb, s['PIECE'], s['PIECE_B'])
            self.assertEqual(got, want)
            self.assertEqual(list(gfar), [(at, to) for at, to in far if to >= 0])

    def python_windows(self, s, fa, fb):
        """(the windows, whether the rewriter has more to look at than them) from its own lists"""
        insl = s['disasm_fn'](fa, fb); ws = s['find_windows'](insl)
        mid = {x.address for w in ws for x in w[1:]}
        into = any((x.mnemonic in ('b', 'bl', 'cbz', 'cbnz', 'tbz', 'tbnz') or x.mnemonic.startswith('b.')) and x.operands[-1].imm in mid for x in insl)
        gap = any(4 * len(w) != w[-1].address + 4 - w[0].address for w in ws)
        return [(w[0].address, w[-1].address + 4) for w in ws], into or gap or any(x.mnemonic == 'br' and x.op_str == 'x18' for x in insl)

    def test_windows(self):
        plain = whole = 0
        for seed in range(3000):
            r = random.Random(seed)
            w = [r.choice((LDXR, LDXR18, STXR, STXR18, STXR, NOP, NOP, NOP, MOV18, ADDS, LDR)) for _ in range(r.randint(3, 40))]
            for word in (UDF, 0xE7FFDEFE, BR18, bcond(r.randint(-9, 9)), cbnz(r.randint(-9, 9)), cbnz(r.randint(-9, 9), 18), b(r.randint(-9, 9))):
                if r.random() < 0.25: w[r.randrange(len(w))] = word
            s = self.scope(w); want, more = self.python_windows(s, 0, 4 * len(w))
            got = self.native.windows(s['IMG'], 0, 4 * len(w))
            if got is None: whole += 1
            else: plain += bool(got); self.assertEqual((got, more), (want, False), f'seed {seed}')
            if not more and 0xE7FFDEFE not in w and UDF not in w: self.assertIsNotNone(got, f'seed {seed}')
        self.assertGreater(plain, 300); self.assertGreater(whole, 300)

    def test_the_longest_window(self):
        """15 instructions between the exclusive pair at most, and the branch after it when it is a cbz / cbnz"""
        for n in (13, 14, 15, 16):
            for tail in (cbnz(-n - 2), NOP):
                s = self.scope([LDXR18] + [NOP] * n + [STXR, tail]); end = 4 * (n + 3)
                want, more = self.python_windows(s, 0, end)
                self.assertFalse(more)
                self.assertEqual(self.native.windows(s['IMG'], 0, end), want)
                self.assertEqual(len(want), int(n < 15))

    def loop(self, r):
        """a loop of 2 to 14 instructions over four registers, back to its first one: polls, counters, list walks, stores, exclusive adds and spin locks, whole or damaged"""
        reg = lambda: r.choice((8, 9, 10, 17)); k = lambda: r.randint(0, 3) << 10
        dnm = lambda op: op | reg() << 16 | reg() << 5 | reg()
        dn = lambda op: op | reg() << 5 | reg()
        one = [lambda: dn(0xB9400000) | k(), lambda: dn(0xF9400000) | k(), lambda: dn(0x39400000), lambda: dn(0xB8400000), lambda: dn(0xB8404400), lambda: dn(0xF8408C00), lambda: dn(0xF9800000),   # loads, prfm
               lambda: dn(0x91000000) | k(), lambda: dn(0x51000000) | k(), lambda: dn(0x31000000) | k(), lambda: dnm(0x8B000000), lambda: dnm(0x6B000000), lambda: dnm(0x8B20C000), lambda: dnm(0xAA0003E0) & ~0x1F0000 | reg() << 16,
               lambda: 0x7100001F | reg() << 5 | k(), lambda: 0xEB00001F | reg() << 16 | reg() << 5, lambda: dn(0x2A0003E0) | reg() << 16, lambda: dnm(0x1A800000), lambda: dn(0x53017C00), lambda: dnm(0x1B007C00),
               lambda: dn(0xB9000000) | k(), lambda: 0xB900001F | reg() << 5, lambda: dn(0xF9000000), lambda: 0x28C00000 | reg() << 10 | reg() << 5 | reg(), lambda: dnm(0xB8606800),
               lambda: NOP, lambda: 0xD503203F, lambda: 0xD503211F, lambda: 0xD503219F, lambda: 0xD5033BBF, lambda: 0xD5033F5F, lambda: 0x889FFC1F | reg() << 5, lambda: dn(0x889FFC00), lambda: dn(0x88DFFC00)]
        form = lambda: r.choice((0x28, 0x29, 0x38, 0x39, 0x69, 0x78, 0x79, 0xA8, 0xA9, 0xB8, 0xB9, 0xF8, 0xF9, 0x0B, 0x4B, 0x8B, 0xCB, 0xEB, 0x11, 0x51, 0x91, 0xD1, 0x1A, 0x9A, 0x13, 0x53)) << 24   # any load, store or arithmetic
        n = reg()
        def rmw(): a, c, x = r.sample((11, 12, 13), 3); return [0x885FFC00 | n << 5 | a, r.choice((0x11000400, 0x51000400)) | a << 5 | c, 0x8800FC00 | x << 16 | n << 5 | c, cbnz(-3, x)]
        def acq(): return [0x885FFC00 | n << 5 | 14, 0x3400006E, 0xD5033F5F, b(-3), 0x880E7C00 | n << 5 | 10, cbnz(-5, 14)]
        def rel(): return [b(2), 0xD5033F5F, 0x885F7C00 | n << 5 | 15, 0x710005FF, 0x54FFFFA1, 0x880FFC1F | n << 5, cbnz(-4, 15)]
        def test(): return [0xB940000E | n << 5, 0x710005DF, 0x54FFFFC0]
        w = []
        while len(w) < r.randint(1, 12): w += r.choice((rmw, acq, rel, test))() if r.random() < 0.12 else [dnm(form() | r.getrandbits(24) & ~0x1F03FF)] if r.random() < 0.2 else [r.choice(one)()]
        if r.random() < 0.3: w[r.randrange(len(w))] = r.choice(one)()
        for _ in range(r.choice((0, 0, 1, 2))):   # a branch inside, forward or to the head
            i = r.randrange(len(w)); to = r.choice((-i, r.randint(1, len(w) - i + 2))); w[i] = r.choice((bcond(to), cbnz(to, reg()), tbz(to) | reg()))
        return w + [r.choice((lambda o: bcond(o), lambda o: cbnz(o, reg()), lambda o: tbz(o) | reg(), b))(-len(w)), RET]

    def waits(self, w, what):
        """how many spin waits patch_nso.py finds in the words w; the native scan has to keep the head of each"""
        s = self.scope(w); _, pairs = self.native.sites(s['IMG'], [(0, 4 * len(w))], s['SPIN_WIN'])
        cand, found = {}, 0
        for t, o in pairs: cand.setdefault(t, []).append(o)
        got = self.native.spin_heads(s['IMG'], pairs)
        for t, bes in cand.items():
            if t in got: self.assertEqual(got[t], bes)
            if s['spin_region'](t, bes):
                found += 1; self.assertIn(t, got, f'{what}: the wait at {t:#x}: ' + ' '.join(f'{x:08x}' for x in w[t // 4:max(bes) // 4 + 1]))
        self.assertLessEqual(set(got), {t for t, bes in cand.items() if s['spin_quick'](t, max(bes))})
        return found

    def test_no_spin_wait_is_left_out(self):
        """every head the native scan drops is one the full check rejects"""
        found = 0
        for seed in range(60):
            r = random.Random(seed); found += self.waits([NOP] * 140 + [x for _ in range(250) for x in self.loop(r)], f'seed {seed}')
        self.assertGreater(found, 1000)

    def test_a_job_queue_poll_is_kept(self):
        """the poll of Breath of the Wild's shape in test_spin_waits.py, and with each of its words replaced: it takes locks, stores and leaves on some paths"""
        new = (NOP, RET, 0xD5033F5F, 0xB940012E, 0x710005DF, 0x91000529, 0x0B19010F, 0xB901028E, 0xB900013F, 0xB8404529, 0x14000002, 0x35000049)   # clrex, loads, compares, steps, stores, branches
        found = [self.waits([x for word in new for x in POLL[:i] + [word] + POLL[i + 1:]], f'word {i}') for i in range(len(POLL) - 1)]
        self.assertTrue(all(found))   # no empty comparison: there are waits left whichever word is replaced

    def test_loops_that_advance_are_dropped(self):
        """a loop that every pass takes a step further ends by itself, and an exclusive retry is no loop of its own: neither is left to the full check, a poll is"""
        ldr, cmp, add = 0xB9400109, 0x7100013F, 0x11000529   # ldr w9,[x8]; cmp w9,#0; add w9,w9,#1
        for what, body, last, kept in (
                ('a poll', [ldr, cmp], bcond, True), ('a poll that changes what it read', [ldr, add, cmp], bcond, True),
                ('a poll that gives up on one way', [ldr, cbnz(4, 9), 0xB9400509, cmp], bcond, True),
                ('a counter', [ldr, 0x9100054A, cmp], bcond, False), ('a counter with a step in a register', [ldr, 0x8B0B014A, cmp], bcond, False),
                ('a cursor moved by the load', [0xB8404509, cmp], bcond, False), ('a cursor moved by a pair load', [0xA8C12909, cmp], bcond, False),
                ('a list', [0xF9400108, 0xF100011F], bcond, False), ('an exclusive add', [0x885FFD09, add, 0x880AFD09], lambda n: cbnz(n, 10), False)):
            w = [NOP] * 4 + body + [last(-len(body)), RET]; s = self.scope(w); back = 4 * (4 + len(body))
            self.assertEqual(self.native.spin_heads(s['IMG'], nso_scan.Pairs(nso_scan.array('I', [16, back]))), {16: [back]} if kept else {}, what)
            self.assertEqual(bool(s['spin_region'](16, [back])), kept, what)

    def test_no_pairs_and_no_library(self):
        self.assertEqual(self.native.spin_heads(bytearray(64), nso_scan.Pairs(nso_scan.array('I'))), {})
        with mock.patch.dict('os.environ', {'DM_NSO_SCAN': ''}): self.assertIsNone(nso_scan.load())
        with mock.patch.dict('os.environ', {'DM_NSO_SCAN': '/nowhere/libnso_scan.dylib'}), mock.patch('builtins.print') as say: self.assertIsNone(nso_scan.load())
        self.assertIn('native scan not used', say.call_args.args[0])

    def test_a_failed_scan_starts_the_rewriter_again_in_python(self):
        with mock.patch.dict('os.environ', {'DM_NSO_SCAN': 'library', 'DM_GAME': 'x'}), mock.patch.object(nso_scan.os, 'execve') as again, mock.patch('builtins.print'): nso_scan.restart('why')
        exe, argv, env = again.call_args.args
        self.assertEqual((exe, argv[1:], env.get('DM_NSO_SCAN'), env['DM_GAME']), (sys.executable, sys.argv, None, 'x'))


if __name__ == '__main__':
    unittest.main()
