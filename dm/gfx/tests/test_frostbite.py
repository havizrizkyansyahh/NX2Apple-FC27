"""The vertex / pixel shader pairs of Frostbite's cas files (EA SPORTS FC 27), which the pipeline prebuild makes the stand-in pipelines from: bundle manifests (which name each shader's code),
permutation resources (one pair each) and the shader program database (groups of vertex and pixel shaders, whose combinations that do not link are left out). Made-up files, no game data."""
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import frostbite
import shader_split as split


def guid(n): return bytes([n]) * 16


def guid_name(g):   # as the manifests write it: a GUID's text form, whose first three groups are little-endian in the 16 bytes
    h = lambda b: b.hex()
    return f'shaders/bytecode/{h(g[3::-1])}-{h(g[5:3:-1])}-{h(g[7:5:-1])}-{h(g[8:10])}-{h(g[10:])}'


def shader(stage, seed, locations=(), code_size=0x100):
    """(control section, code area): a vertex shader that writes, or a pixel shader that reads, these generic attributes"""
    ctl, code = bytearray(0x880), bytearray(code_size)
    ctl[:8] = split.CTL_MAGIC + b'\1\0\0\0'
    struct.pack_into('<I', ctl, 0x20, len(ctl)); struct.pack_into('<I', ctl, 0x704, len(code))
    code[:4] = split.GFX_MAGIC; code[0x80:0x84] = struct.pack('<I', seed)
    struct.pack_into('<I', code, 0x30, {'vs': 1, 'ps': 5}[stage] << 10 | (1 if stage == 'vs' else 2))
    for a in locations:
        if stage == 'vs': code[0x30 + 54 + a // 2] |= 0xf << (4 * (a % 2))
        else: code[0x30 + 24 + a] = 0xaa
    return bytes(ctl), bytes(code)


def bytecode(ctl, code):   # the resource of one shader: a header, reflection, the code area and right after it the control section, whose hash (+0x7d0) differs from the copy the game sets
    ctl = ctl[:0x7d0] + hashlib.sha256(code).digest()[:24] + ctl[0x7e8:]
    return bytes(0x20) + b'VNVN' + b'reflection'.ljust(0x4c, b'\0') + code + ctl


def permutation(v, p): return struct.pack('<QQQQ', 5, 0x20, 0, 0) + v + p + struct.pack('<I', 8)


def database(vertex, pixel, groups):
    """The shader program database: vertex / pixel = shader ids in record order; groups = [(vertex records, pixel records)]"""
    def record(k, g, stage):
        lists = b''.join(struct.pack('<I', n) + bytes(n * size) for n, size in ((1, 12), (2, 8), (1, 6), (0, 8), (1, 4 if stage == 0 else 8)))
        return f'Nx/effect_{stage}_{k}\0'.encode() + g + bytes(100 if stage == 0 else 0) + lists + struct.pack('<I', 0x100)
    out = bytes(0x10)
    for stage in range(13):
        ids = {0: vertex, 1: pixel}.get(stage, [])
        body = struct.pack('<I', len(ids)) + b''.join(record(k, g, stage) for k, g in enumerate(ids))
        out += struct.pack('<I', len(body)) + body
    refs, table = [], b''
    for vs, ps in groups:
        n, at = [0] * 13, [0] * 13
        for stage, records in ((0, vs), (1, ps)): n[stage], at[stage] = len(records), len(refs); refs += records
        table += struct.pack('<26H', *n, *at)
    out += struct.pack('<I', len(groups)) + table
    out += struct.pack('<I', len(groups)) + b''.join(struct.pack('<II', 0x1000 + i, i) for i in range(len(groups)))
    return out + struct.pack('<I', len(refs)) + b''.join(struct.pack('<II', 0, r) for r in refs)


def blocks(data):
    """A resource as the cas file keeps it: blocks of up to 256 KB decoded, here stored without compression. Header: u32 decoded size, u16 compression with bits 16 to 19 of the stored size as
    its low digit, u16 the rest of the stored size"""
    return b''.join(struct.pack('>IHH', len(c), 0x0070 | len(c) >> 16, len(c) & 0xffff) + c for c in (data[i:i + 0x40000] for i in range(0, len(data), 0x40000)))


def manifest(resources):
    """A bundle manifest behind its length field: resources = [(name, stored bytes, decoded size)]"""
    strings, at = b'', []
    for name, _, _ in resources: at.append(len(strings)); strings += name.encode() + b'\0'
    n = len(resources)
    body = b''.join(hashlib.sha1(b).digest() for _, b, _ in resources) + b''.join(struct.pack('<II', o, size) for o, (_, _, size) in zip(at, resources))
    body += bytes(4 * n) + bytes(16 * n) + bytes(8 * n)   # resource types, metadata, ids
    so = 32 + len(body); out = struct.pack('<8I', 0x9D798ED6, n, 0, n, 0, so, so + len(strings), 0) + body + strings
    return struct.pack('>I', len(out)) + out


class Frostbite(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.tmp = Path(t.name)
        self.vs = [shader('vs', 1, (0, 1)), shader('vs', 2, (0,))]
        self.ps = [shader('ps', 3, (0,)), shader('ps', 4, (0, 1)), shader('ps', 5)]
        self.id = {s: guid(16 + k) for k, s in enumerate(self.vs + self.ps)}
        # the shader map's shaders: as the game sets them (captured at run time)
        self.keys = {split.skey(*s): ('/nvn_capture/x', st, *s) for st, ss in (('vs', self.vs), ('ps', self.ps)) for s in ss}
        self.stored = {s: blocks(bytecode(*s)) for s in self.id}
        self.names = manifest([('design/other', b'x', 1)] + [(guid_name(g), self.stored[s], len(bytecode(*s))) for s, g in self.id.items()])

    def pair(self, v, p): return split.skey(*self.vs[v]), split.skey(*self.ps[p])

    def pairs(self, *files):   # the pairs of these cas files, each read on its own as the split's workers do
        refs = []
        for k, data in enumerate(files):
            path = self.tmp / f'cas_{k}.cas'; path.write_bytes(data)
            rel, uniq, pr, extra = split.scan_file((str(path), path.name, (split.FBCAS,)))
            self.assertEqual((uniq, pr), ({}, set()))   # the shaders themselves come from the run-time capture
            refs.append(extra)
        return split.fb_pairs(refs, self.keys)

    def test_permutations(self):
        ids = [self.id[s] for s in (self.vs[0], self.ps[1], self.vs[1], self.ps[0])]
        code = b''.join(self.stored.values()); perm = blocks(permutation(*ids[:2])) + blocks(permutation(*ids[2:]))
        want = {self.pair(0, 1), self.pair(1, 0)}
        self.assertEqual(self.pairs(self.names + code + perm), want)
        self.assertEqual(self.pairs(perm, code, self.names), want)   # a manifest may name what another cas file holds

    def test_a_resource_right_before_a_manifest(self):
        perm = blocks(permutation(self.id[self.vs[0]], self.id[self.ps[0]]))
        parts = [self.stored[s] + manifest([('design/other', b'x', 1)]) for s in self.id]
        self.assertEqual(self.pairs(b''.join(parts) + perm + self.names), {self.pair(0, 0)})

    def test_code_over_several_blocks(self):
        big = shader('ps', 9, (0,), code_size=0x40000); g = guid(99); data = bytecode(*big); self.keys[split.skey(*big)] = ('/nvn_capture/x', 'ps', *big)
        self.assertGreater(len(data), 0x40000)
        names = manifest([(guid_name(g), blocks(data), len(data)), (guid_name(self.id[self.vs[0]]), self.stored[self.vs[0]], 1)])
        self.assertEqual(self.pairs(names + blocks(data) + self.stored[self.vs[0]] + blocks(permutation(self.id[self.vs[0]], g))), {(split.skey(*self.vs[0]), split.skey(*big))})

    def test_program_database(self):
        v, p = [self.id[s] for s in self.vs], [self.id[s] for s in self.ps]
        db = database(v, p, [([0, 1], [0, 1]), ([1], [2])])
        # every vertex shader of a group with every pixel shader of it, without the pair that does not link: vertex 1 does not write attribute 1, which pixel 1 reads
        self.assertEqual(self.pairs(self.names + b''.join(self.stored.values()) + blocks(db)), {self.pair(0, 0), self.pair(0, 1), self.pair(1, 0), self.pair(1, 2)})

    def test_a_database_of_another_layout_gives_no_pairs(self):
        v, p = [self.id[s] for s in self.vs], [self.id[s] for s in self.ps]
        db = database(v, p, [([0], [0])])
        for bad in (db[:-3], db[:0x200], db[:0x14] + b'\xff\xff\xff\x7f' + db[0x18:]):
            with self.subTest(size=len(bad)): self.assertEqual(self.pairs(self.names + b''.join(self.stored.values()) + blocks(bad)), set())

    def test_shaders_without_a_library_are_left_out(self):   # not captured (a capture not complete yet), or named by no manifest
        perm = blocks(permutation(self.id[self.vs[0]], self.id[self.ps[0]])) + blocks(permutation(self.id[self.vs[0]], guid(200)))
        code = b''.join(self.stored.values())
        del self.keys[split.skey(*self.ps[0])]
        self.assertEqual(self.pairs(self.names + code + perm), set())

    def test_a_pair_goes_vertex_then_pixel(self):
        perm = blocks(permutation(self.id[self.ps[0]], self.id[self.vs[0]])) + blocks(permutation(self.id[self.vs[0]], self.id[self.vs[1]]))
        self.assertEqual(self.pairs(self.names + b''.join(self.stored.values()) + perm), set())


class Table(unittest.TestCase):
    def test_header_names_the_source(self):   # the prebuild's stamp covers the header: it stays as it was for a game without Frostbite pairs, or every such game's archive would be made again
        agl = split.pso_pairs_text({('v', 'p')}, set())
        self.assertEqual(agl, '# kind: evidence  vertex / pixel shader pairs of agl program variations (BAHS) that shader_pairs.tsv does not hold, for the pipeline prebuild only '
                              '(generated by dm/gfx/tools/shader_split.py, do not edit): vertex key <TAB> pixel key\nv\tp\n')
        fb = split.pso_pairs_text(set(), {('w', 'q'), ('v', 'p')})
        self.assertTrue(fb.startswith('# kind: evidence  ')); self.assertIn('Frostbite', fb.split('\n')[0]); self.assertEqual(fb.split('\n')[1:], ['v\tp', 'w\tq', ''])


if __name__ == '__main__':
    unittest.main()
