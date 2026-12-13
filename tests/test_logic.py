'''
test_logic.py - host-side unit tests for every part that can be wrong without
the robot being present.

Run on a laptop, not on the board:

    python test_logic.py

Covers the three assessed tasks:
    Task 1  the 5x5 glyph set
    Task 2  the serial frame format
    Task 3  SHA-256, HMAC, the keystream and the encrypted registry

Nothing here needs a camera, a K210 or a micro:bit, which is the point: the
parts that are hard to debug on the hardware are tested where debugging is
cheap.
'''

import hashlib
import hmac
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# The same file is run from two layouts: beside the source (code/) and from a
# tests/ folder one level down inside the repository. Look for k210/ and
# microbit/ in both places rather than hard-coding one of them.
for _base in (HERE, os.path.join(HERE, '..')):
    for _sub in ('k210', 'microbit'):
        _p = os.path.abspath(os.path.join(_base, _sub))
        if os.path.isdir(_p) and _p not in sys.path:
            sys.path.insert(0, _p)

import crypto                     # noqa: E402
import facevault                  # noqa: E402
import led_digits                 # noqa: E402
import protocol                   # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(('  ok   ' if cond else '  FAIL ') + name
          + (('  ' + detail) if detail and not cond else ''))


# ==========================================================================
print('Task 1 - LED digit glyphs')
# ==========================================================================
for ch, glyph in led_digits.DIGITS.items():
    rows = glyph.split(':')
    check('glyph %s is 5x5' % ch,
          len(rows) == 5 and all(len(r) == 5 for r in rows))
    check('glyph %s uses only 0/9' % ch,
          all(set(r) <= set('09') for r in rows))
    lit = glyph.count('9')
    check('glyph %s has 6..20 lit LEDs' % ch, 6 <= lit <= 20, 'lit=%d' % lit)

check('all ten glyphs distinct', len(set(led_digits.DIGITS.values())) == 10)
check('three non-digit symbols distinct',
      len(set(led_digits.SYMBOLS.values())) == 3)
check('symbols do not duplicate digits',
      not (set(led_digits.SYMBOLS.values()) & set(led_digits.DIGITS.values())))

# ==========================================================================
print('Task 2 - serial frame format')
# ==========================================================================
check('recognised frame parses',
      protocol.parse('08Y03') == (protocol.KIND_PERSON, 3))
check('person 00 parses', protocol.parse('08Y00') == (protocol.KIND_PERSON, 0))
check('two-digit person parses',
      protocol.parse('08Y12') == (protocol.KIND_PERSON, 12))
check('unknown face parses',
      protocol.parse('08N') == (protocol.KIND_UNKNOWN, None))
check('empty body is none', protocol.parse('') == (protocol.KIND_NONE, None))
check('garbage is none, not a wrong number',
      protocol.parse('08X99') == (protocol.KIND_NONE, None))
check('Y without digits is none',
      protocol.parse('08Y') == (protocol.KIND_NONE, None))
check('trailing field separator still parses',
      protocol.parse('08Y07,') == (protocol.KIND_PERSON, 7))

check('encode/parse round trip',
      protocol.parse(protocol.encode(protocol.KIND_PERSON, 5)[1:-1]) ==
      (protocol.KIND_PERSON, 5))
check('encode unknown round trip',
      protocol.parse(protocol.encode(protocol.KIND_UNKNOWN)[1:-1]) ==
      (protocol.KIND_UNKNOWN, None))
check('encode none is just the terminator',
      protocol.encode(protocol.KIND_NONE) == '#')

r = protocol.Reader()
check('reader splits two frames in one chunk',
      [protocol.parse(f) for f in r.feed('$08Y01,#$08Y02,#')] ==
      [(protocol.KIND_PERSON, 1), (protocol.KIND_PERSON, 2)])

r = protocol.Reader()
check('half a frame yields nothing yet', r.feed('$08Y0') == [])
check('the second half completes the frame',
      [protocol.parse(f) for f in r.feed('4,#')] == [(protocol.KIND_PERSON, 4)])

r = protocol.Reader()
check('noise before the start marker is discarded',
      [protocol.parse(f) for f in r.feed('xx$08N,#')] ==
      [(protocol.KIND_UNKNOWN, None)])

r = protocol.Reader()
r.feed('$08Y09,#')
check('an earlier frame does not corrupt the next one',
      [protocol.parse(f) for f in r.feed('$08Y11,#')] ==
      [(protocol.KIND_PERSON, 11)])

# ==========================================================================
print('Task 3 - SHA-256 and HMAC against hashlib')
# ==========================================================================
vectors = [b'', b'abc', b'a' * 55, b'a' * 56, b'a' * 63, b'a' * 64,
           b'a' * 1000, bytes(range(256))]
ok = True
for v in vectors:
    if crypto.sha256(v) != hashlib.sha256(v).digest():
        ok = False
        print('    mismatch at length', len(v))
check('sha256 matches hashlib over 8 vectors', ok)

ok = True
for _ in range(200):
    k = bytes(random.randrange(256) for _ in range(random.randrange(0, 200)))
    m = bytes(random.randrange(256) for _ in range(random.randrange(0, 300)))
    if crypto.hmac_sha256(k, m) != hmac.new(k, m, hashlib.sha256).digest():
        ok = False
        break
check('hmac matches hashlib over 200 randomised pairs', ok)

check('hexlify/unhexlify round trip',
      crypto.unhexlify(crypto.hexlify(b'\x00\x0f\xf0\xff')) ==
      b'\x00\x0f\xf0\xff')
try:
    crypto.unhexlify('abc')
    check('unhexlify rejects an odd length', False)
except ValueError:
    check('unhexlify rejects an odd length', True)

# ==========================================================================
print('Task 3 - keystream')
# ==========================================================================
key = b'\x00' * 16 + b'\xff' * 16
plain = bytes(range(64))
s1 = crypto.keystream(key, b'nonce001', len(plain))
s2 = crypto.keystream(key, b'nonce002', len(plain))
check('keystream has the requested length', len(s1) == len(plain))
check('keystream is not all zeros', s1 != b'\x00' * len(plain))
check('different nonce gives a different stream', s1 != s2)
check('same nonce is reproducible',
      crypto.keystream(key, b'nonce001', len(plain)) == s1)
check('xor round trip recovers the plaintext',
      crypto.xor_bytes(crypto.xor_bytes(plain, s1), s1) == plain)
check('ciphertext differs from plaintext',
      crypto.xor_bytes(plain, s1) != plain)

# ==========================================================================
print('Task 3 - encrypted registry')
# ==========================================================================
TMP = os.path.join(HERE, '_test_faces.db')
TMP2 = os.path.join(HERE, '_test_faces2.db')
for f in (TMP, TMP2):
    if os.path.exists(f):
        os.remove(f)

FEATURE_A = [0.125 * i for i in range(128)]
FEATURE_B = [-0.5 + 0.01 * i for i in range(128)]

vault = facevault.FaceVault(key, path=TMP)
tag_a = vault.add(FEATURE_A, 1)
tag_b = vault.add(FEATURE_B, 2)
check('two people enrolled', vault.count() == 2)
check('tags are 16 hex characters',
      len(tag_a) == 16 and all(c in '0123456789abcdef' for c in tag_a))
check('tags are distinct', tag_a != tag_b)
check('tags are stable for the same feature',
      vault.person_tag(FEATURE_A) == tag_a)
check('a one-float change gives a different tag',
      vault.person_tag([FEATURE_A[0] + 0.001] + FEATURE_A[1:]) != tag_a)

vault.save()
raw = open(TMP).read()
check('registry file is not empty', len(raw) > 40)
check('registry carries a header comment', raw.startswith('#'))
check('records are six comma-separated fields',
      all(len(line.split(',')) == 6 for line in raw.splitlines()
          if line and not line.startswith('#')))
records = [l for l in raw.splitlines() if l and not l.startswith('#')]
check('one line per enrolled person', len(records) == 2)
check('no decimal feature value appears in the file',
      '15.875000' not in raw and '3.875000' not in raw)
check('the tag of a stored person is not written in clear either',
      tag_a not in raw)

reloaded = facevault.FaceVault(key, path=TMP)
count = reloaded.load()
check('registry reloads', count == 2)
check('reloaded digits are preserved', reloaded.digits == [1, 2])
check('reloaded tags match the originals', reloaded.tags == [tag_a, tag_b])
check('reloaded feature round trips within 1e-6',
      all(abs(a - b) < 1e-6 for a, b in zip(reloaded.features[0], FEATURE_A)))
check('nothing was rejected on a clean load', reloaded.rejected == 0)

# --- tampering -----------------------------------------------------------
lines = raw.splitlines()
body = [i for i, l in enumerate(lines) if l and not l.startswith('#')][0]
fields = lines[body].split(',')
ct = fields[4]
fields[4] = ct[:-2] + ('00' if ct[-2:] != '00' else '11')
lines[body] = ','.join(fields)
open(TMP2, 'w').write('\n'.join(lines) + '\n')

tampered = facevault.FaceVault(key, path=TMP2)
kept = tampered.load()
check('a flipped ciphertext byte is rejected', tampered.rejected >= 1)
check('the tampered record is not offered as a match', kept <= 1)

# --- wrong key -----------------------------------------------------------
other = facevault.FaceVault(b'\x7f' * 32, path=TMP)
kept = other.load()
check('a different key cannot decrypt the registry', kept == 0)
check('a different key marks every record invalid', other.rejected == 2)

# --- wipe and destroy ----------------------------------------------------
vault.wipe()
check('wipe empties the in-memory registry', vault.count() == 0)
after = facevault.FaceVault(key, path=TMP)
check('wipe empties the file', after.load() == 0)

keyfile = os.path.join(HERE, '_test_face.key')
open(keyfile, 'wb').write(key)
check('destroy_key removes the key file',
      vault.destroy_key(keyfile) and not os.path.exists(keyfile))
check('destroy_key on a missing file reports failure',
      vault.destroy_key(keyfile) is False)

# --- key creation --------------------------------------------------------
newkey_path = os.path.join(HERE, '_test_new.key')
if os.path.exists(newkey_path):
    os.remove(newkey_path)
k1, origin1 = facevault.load_or_create_key(newkey_path)
check('a key is created on first boot', len(k1) == 16)
check('the created key reports its origin',
      origin1 in ('urandom', 'chip-id', 'clock', 'key_write_failed'))
k2, origin2 = facevault.load_or_create_key(newkey_path)
check('the key is reused on the next boot', k1 == k2 and origin2 == 'loaded')
os.remove(newkey_path)

# ==========================================================================
for f in (TMP, TMP2):
    if os.path.exists(f):
        os.remove(f)

print()
print('%d passed, %d failed' % (len(PASS), len(FAIL)))
if FAIL:
    print('FAILURES: ' + ', '.join(FAIL))
    sys.exit(1)
