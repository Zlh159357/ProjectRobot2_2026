'''
crypto.py - SHA-256, HMAC-SHA256 and a keyed keystream, in pure Python.

MaixPy on the K210 does not reliably expose ``hashlib``, and the project needs
hashing in two places: a per-person tag that identifies a stored template, and
a keystream that encrypts those templates on the SD card.  Both are built here
on one primitive, so there is only one thing to get right and only one thing to
test.

The module is written in the subset of Python that both MaixPy and CPython
accept: no ``int.to_bytes``, no slicing a ``memoryview``, no type hints, no
f-strings.  That is what allows the whole file to be unit-tested on a laptop.

Reference: FIPS 180-4 (Secure Hash Standard) and RFC 2104 (HMAC).
'''

__all__ = ['sha256', 'hmac_sha256', 'keystream', 'xor_bytes', 'hexlify',
           'unhexlify']

_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

_H0 = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
       0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)

_MASK = 0xFFFFFFFF
_HEX = '0123456789abcdef'


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & _MASK


def _pad(msg):
    ml = len(msg) * 8
    out = bytearray(msg)
    out.append(0x80)
    while len(out) % 64 != 56:
        out.append(0x00)
    out += bytes((0, 0, 0, 0))
    out += bytes(((ml >> 24) & 0xFF, (ml >> 16) & 0xFF,
                  (ml >> 8) & 0xFF, ml & 0xFF))
    return out


def _compress(state, block):
    w = [0] * 64
    for i in range(16):
        j = i * 4
        w[i] = (block[j] << 24) | (block[j + 1] << 16) | \
               (block[j + 2] << 8) | block[j + 3]
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _MASK

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e & _MASK) & g)
        t1 = (h + s1 + ch + _K[i] + w[i]) & _MASK
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + maj) & _MASK
        h, g, f, e = g, f, e, (d + t1) & _MASK
        d, c, b, a = c, b, a, (t1 + t2) & _MASK

    return ((state[0] + a) & _MASK, (state[1] + b) & _MASK,
            (state[2] + c) & _MASK, (state[3] + d) & _MASK,
            (state[4] + e) & _MASK, (state[5] + f) & _MASK,
            (state[6] + g) & _MASK, (state[7] + h) & _MASK)


def sha256(data):
    '''Return the 32-byte SHA-256 digest of *data* (bytes or str).'''
    if not isinstance(data, (bytes, bytearray)):
        data = bytes(data, 'utf-8')
    state = _H0
    padded = _pad(data)
    for off in range(0, len(padded), 64):
        state = _compress(state, padded[off:off + 64])
    out = bytearray(32)
    for i in range(8):
        v = state[i]
        out[i * 4] = (v >> 24) & 0xFF
        out[i * 4 + 1] = (v >> 16) & 0xFF
        out[i * 4 + 2] = (v >> 8) & 0xFF
        out[i * 4 + 3] = v & 0xFF
    return bytes(out)


def hmac_sha256(key, msg):
    '''Return the 32-byte HMAC-SHA256 of *msg* under *key* (RFC 2104).'''
    if not isinstance(key, (bytes, bytearray)):
        key = bytes(key, 'utf-8')
    if not isinstance(msg, (bytes, bytearray)):
        msg = bytes(msg, 'utf-8')
    if len(key) > 64:
        key = sha256(key)
    key = bytes(key) + b'\x00' * (64 - len(key))
    inner = bytes(b ^ 0x36 for b in key)
    outer = bytes(b ^ 0x5C for b in key)
    return sha256(outer + sha256(inner + msg))


def keystream(key, nonce, length):
    '''HMAC-SHA256 in counter mode, used as a stream cipher.

    This is the standard "PRF in counter mode" construction: the output is
    indistinguishable from random to anyone without the key, and it needs no
    block cipher, which the K210 MaixPy build does not expose.
    '''
    if not isinstance(nonce, (bytes, bytearray)):
        nonce = bytes(nonce, 'utf-8')
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac_sha256(key, bytes(nonce) + bytes((
            (counter >> 24) & 0xFF, (counter >> 16) & 0xFF,
            (counter >> 8) & 0xFF, counter & 0xFF)))
        out += block
        counter += 1
    return bytes(out[:length])


def xor_bytes(a, b):
    out = bytearray(len(a))
    for i in range(len(a)):
        out[i] = a[i] ^ b[i]
    return bytes(out)


def hexlify(data):
    out = []
    for byte in data:
        out.append(_HEX[byte >> 4])
        out.append(_HEX[byte & 0x0F])
    return ''.join(out)


def unhexlify(text):
    text = text.strip()
    if len(text) % 2:
        raise ValueError('odd hex length')
    out = bytearray(len(text) // 2)
    for i in range(0, len(text), 2):
        hi = _HEX.index(text[i].lower())
        lo = _HEX.index(text[i + 1].lower())
        out[i // 2] = (hi << 4) | lo
    return bytes(out)
