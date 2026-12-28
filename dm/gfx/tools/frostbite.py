#!/usr/bin/env python3
# Which vertex and pixel shaders a Frostbite game draws together, from its cas files (EA SPORTS FC 27; checked on 1.8F.2caf). shader_split.py's fbcas_shaders walks the blocks and hands them to
# a Reader; fb_pairs there joins what the Readers of all cas files found. Layouts, little-endian unless said otherwise, worked out on that game's files:
#   · Resource: the blocks from one on up to and with the first that decodes to other than 0x40000 bytes. The bundles know it by the SHA-1 of its stored bytes, block headers included
#   · Bundle manifest: between the blocks, uncompressed, behind a big-endian u32 length. Magic 0x9D798ED6, then u32 ×7: entries, ebx, res, chunks, string table offset, metadata offset and size
#       (offsets from the magic); at +0x20 the SHA-1 of every entry (ebx, then res, then chunks), {u32 name offset, u32 size} per ebx and per res, u32 type per res, 16 bytes of metadata per res,
#       u64 id per res, 0x18 bytes per chunk, and the string table the name offsets count from
#   · shaders/bytecode/<GUID>: one shader. +0x20 'VNVN', reflection, the code area, and right after it the control section (NVN's: magic 0x98761234, 1; +0x20 its own length, +0x704 the code's)
#   · Permutation of an expression shader (68 bytes; a compute shader's has 52): u64 0x20 at +8, the GUIDs of its vertex and pixel shader at +0x20 and +0x30, u32 8 at +0x40
#   · systems/render/shaderprogramdb: the engine's own effects. A 0x10-byte header, 13 stage sections (0 vertex, 1 pixel, 5 compute, the others empty here) {u32 size, u32 count, records}, then
#       u32 count and the groups {u16 records per stage ×13, u16 first reference per stage ×13}, u32 count and {u32 name hash, u32 group}, u32 count and the references {u32 permutation key,
#       u32 record of the stage's section}. A record: its name, the shader's GUID, 100 bytes of vertex declaration (vertex only), five lists {u32 count, entries of 12, 8, 6, 8 and 8 bytes (the
#       last 4 for vertex)}, u32. A group says which permutations an effect has, not which go together: its pairs are every vertex shader with every pixel shader, fb_pairs drops those that do not link
import hashlib, struct

BLOCK = 0x40000   # decoded size of every block of a resource but its last
MANIFEST = struct.pack('<I', 0x9D798ED6)
CONTROL = bytes.fromhex('3412769801000000')
CODE_NAME = b'shaders/bytecode/'


def manifests(d):
    """{offset of a bundle manifest's length field: offset of its end} of a cas file"""
    out, i = {}, d.find(MANIFEST)
    while i >= 0:
        n = struct.unpack_from('>I', d, i - 4)[0] if i >= 4 else 0
        if 32 <= n <= len(d) - i and struct.unpack_from('<I', d, i + 4)[0] == sum(struct.unpack_from('<3I', d, i + 8)): out[i - 4] = i + n; i = d.find(MANIFEST, i + n)
        else: i = d.find(MANIFEST, i + 4)
    return out


def code_names(d, i):
    """{SHA-1 of the stored bytes: GUID} of the shader code resources the manifest behind the length field at i names"""
    i += 4; total, ebx, res, _, strings = struct.unpack_from('<5I', d, i + 4); out, at = {}, i + 32 + 20 * total + 8 * ebx
    for k in range(res):
        o = i + strings + struct.unpack_from('<I', d, at + 8 * k)[0]
        if d[o:o + len(CODE_NAME)] != CODE_NAME: continue
        try: g = bytes.fromhex(d[o + len(CODE_NAME):o + len(CODE_NAME) + 36].decode().replace('-', ''))
        except ValueError: continue
        out[bytes(d[i + 32 + 20 * (ebx + k):i + 52 + 20 * (ebx + k)])] = g[3::-1] + g[5:3:-1] + g[7:5:-1] + g[8:]
    return out


def bytecode(x):
    """a shader code resource → (control section, code area), or None"""
    i = x.find(CONTROL)
    while i >= 0:
        if i + 0x760 <= len(x):
            n, m = struct.unpack_from('<I', x, i + 0x20)[0], struct.unpack_from('<I', x, i + 0x704)[0]
            if 0x760 <= n <= len(x) - i and 0x80 <= m <= i and x[i - m + 1:i - m + 4] == b'\x56\x34\x12': return x[i:i + n], x[i - m:i]   # a graphics (0x12345678) or compute (0x12345679) code header
        i = x.find(CONTROL, i + 4)


def shader_id(ctl, code):
    """what a shader is but for the hash its compiler left in the control section (+0x7d0, 24 bytes): the files hold copies that differ only there, and the game loads one of them"""
    return hashlib.sha1(ctl[:0x7d0] + ctl[0x7e8:0x880] + code).digest()


def program_pairs(x):
    """the shader program database → {(vertex GUID, pixel GUID)}, or None when its layout is another"""
    def u(o): return struct.unpack_from('<I', x, o)[0]
    try:
        o, ids = 0x10, []
        for stage in range(13):
            end, n, o, guids = o + 4 + u(o), u(o + 4), o + 8, []
            for _ in range(n):
                o = x.index(b'\0', o, end) + 1; guids.append(x[o:o + 16]); o += 16 + (100 if stage == 0 else 0)
                for size in (12, 8, 6, 8, 4 if stage == 0 else 8): o += 4 + size * u(o)
                o += 4
                if o > end: return None
            if o != end: return None
            ids.append(guids)
        groups = [struct.unpack_from('<26H', x, o + 4 + 52 * k) for k in range(u(o))]; o += 4 + 52 * len(groups); o += 4 + 8 * u(o)
        refs = [u(o + 8 + 8 * k) for k in range(u(o))]
        if o + 4 + 8 * len(refs) != len(x): return None
        return {(ids[0][v], ids[1][p]) for g in groups for v in refs[g[13]:g[13] + g[0]] for p in refs[g[14]:g[14] + g[1]]}
    except (struct.error, ValueError, IndexError): return None


class Reader:
    """The shader resources of one cas file (d: its bytes), known by their content. After the walk: names {SHA-1: GUID}, code {SHA-1: shader_id}, pairs {(vertex GUID, pixel GUID)}"""
    def __init__(self, d):
        self.d, self.manifests, self.names, self.code, self.pairs, self.unread = d, manifests(d), {}, {}, set(), 0
        self.parts, self.start, self.end = [], 0, 0
        for i in self.manifests: self.names.update(code_names(d, i))

    def block(self, i, end, data):
        """the block at i (its stored bytes end at end) that decodes to data"""
        if self.end != i: self.parts = []   # something else lies between: the resource before it is not whole
        self.end = end
        if not self.parts:
            if not (data[0x20:0x24] == b'VNVN' or data[0x18:0x1b] == b'Nx/' or self.permutation(data)): return
            self.start = i
        self.parts.append(data)
        if len(data) == BLOCK: return   # it goes on in the next block
        x, self.parts = b''.join(self.parts), []
        if p := self.permutation(x): self.pairs.add(p)
        elif x[0x20:0x24] == b'VNVN':
            if s := bytecode(x): self.code[hashlib.sha1(self.d[self.start:end]).digest()] = shader_id(*s)
        elif (p := program_pairs(x)) is not None: self.pairs |= p
        else: self.unread += 1

    @staticmethod
    def permutation(x):
        if len(x) == 0x44 and struct.unpack_from('<Q', x, 8)[0] == 0x20 and struct.unpack_from('<I', x, 0x40)[0] == 8: return x[0x20:0x30], x[0x30:0x40]
