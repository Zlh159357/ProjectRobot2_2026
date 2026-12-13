'''
facevault.py - Task 3: protecting the stored face templates.

The recognition pipeline produces, for each enrolled person, a feature vector
of a few hundred floats.  That vector is biometric data: it is not an image,
but it is a stable numeric description of a face and it can be matched against
other faces.  A straightforward implementation keeps a list of these vectors in
RAM and writes them to the SD card so that enrolment survives a reboot.  That
is the file this module exists to avoid.

Design
------
For every enrolled person the vault keeps

    tag      = HMAC-SHA256(key, feature_bytes)[0:8]      (identity, one way)
    digit    = the number that person is shown
    ct       = feature_bytes XOR keystream(key, nonce)   (confidentiality)
    mac      = HMAC-SHA256(key, nonce || ct)[0:8]        (integrity)

Only (digit, nonce, ct, mac) is written to the card.  The raw feature vector
never reaches the filesystem, and the tag - which is what the HUD and the log
show - is a one-way function of it.

Properties that follow, each of which is a deliberate decision:

  * Confidentiality.  Reading /sd/faces.db yields ciphertext.  The keystream
    is HMAC-SHA256 in counter mode, which the K210 can compute without a block
    cipher; the same primitive is already needed for the tag, so there is one
    cryptographic implementation to test instead of two.
  * Integrity.  A single flipped byte in ct fails the MAC, the record is
    rejected, and the person is simply not recognised.  The failure direction
    is "deny", never "accept the wrong person".
  * Device binding.  The key lives in /sd/face.key and is generated on first
    boot.  Copying faces.db to another board does not carry the key, so the
    copy is useless.
  * Erasure.  destroy_key() makes every stored record permanently unreadable,
    which is the Article 17 behaviour: deletion that cannot be undone, as
    opposed to a row marked as deleted.

Known limitation, stated rather than hidden: the key sits on the same card as
the ciphertext.  Anyone who takes the whole device gets both.  The protection
is therefore against partial disclosure - a copied database, a card left in a
card reader, a screenshot of the file - and not against an attacker holding the
board.  This is the honest position and the report says so.
'''

import struct

import crypto
import config

try:
    import uos as os_mod
except ImportError:                     # CPython, for the host-side tests
    import os as os_mod


TAG_BYTES = 8
MAC_BYTES = 8
NONCE_BYTES = 8
KEY_BYTES = 16
HEADER = 'v1'
COMMENT = '# tag_keyed records: digit, n, nonce, ciphertext, mac\n'


# --------------------------------------------------------------------------
# entropy and key
# --------------------------------------------------------------------------
def entropy_bytes(n):
    '''Return *n* bytes of best-available randomness on this board.

    os.urandom uses the hardware RNG when the port has one.  The fallbacks are
    progressively weaker and are recorded in the boot log, because a key that
    silently came from a clock is a different security claim from one that came
    from a TRNG.
    '''
    try:
        data = os_mod.urandom(n)
        if data and len(data) == n:
            return data, 'urandom'
    except Exception:
        pass
    try:
        import machine
        uid = machine.unique_id()
        seed = crypto.sha256(bytes(uid) + b'|' + _clock_salt())
        return seed[:n], 'chip-id'
    except Exception:
        pass
    seed = crypto.sha256(_clock_salt())
    return seed[:n], 'clock'


def _clock_salt():
    import time
    parts = []
    try:
        parts.append(str(time.time()))
    except Exception:
        parts.append('t')
    try:
        parts.append(str(time.ticks_ms()))
    except Exception:
        parts.append('m')
    return ('|'.join(parts)).encode()


def load_or_create_key(path=None, log=None):
    '''Read the device key, creating it on first boot.  Returns (key, origin).'''
    path = path or config.KEY_PATH
    try:
        with open(path, 'rb') as f:
            key = f.read()
        if len(key) == KEY_BYTES:
            return key, 'loaded'
    except Exception:
        pass
    key, origin = entropy_bytes(KEY_BYTES)
    try:
        with open(path, 'wb') as f:
            f.write(key)
    except Exception:
        # A read-only card still allows the session to run; persistence of the
        # registry will then fail loudly at save time rather than silently.
        if log:
            log('event=key_write_failed')
    if log:
        log('event=key_created origin=%s' % origin)
    return key, origin


# --------------------------------------------------------------------------
# record encoding
# --------------------------------------------------------------------------
def _pack(feature):
    out = bytearray()
    for v in feature:
        out += struct.pack('>f', float(v))
    return bytes(out)


def _unpack(data, n):
    feature = []
    for i in range(n):
        feature.append(struct.unpack('>f', data[i * 4:i * 4 + 4])[0])
    return feature


class Record(object):
    __slots__ = ('digit', 'nonce', 'ct', 'mac', 'n')

    def __init__(self, digit, nonce, ct, mac, n):
        self.digit = digit
        self.nonce = nonce
        self.ct = ct
        self.mac = mac
        self.n = n

    def line(self):
        return '%s,%d,%d,%s,%s,%s' % (
            HEADER, self.digit, self.n,
            crypto.hexlify(self.nonce), crypto.hexlify(self.ct),
            crypto.hexlify(self.mac))

    @staticmethod
    def parse(line):
        parts = line.strip().split(',')
        if len(parts) != 6 or parts[0] != HEADER:
            return None
        try:
            digit = int(parts[1])
            n = int(parts[2])
            nonce = crypto.unhexlify(parts[3])
            ct = crypto.unhexlify(parts[4])
            mac = crypto.unhexlify(parts[5])
        except Exception:
            return None
        if n <= 0 or n > 4096 or len(ct) != n * 4 or len(nonce) != NONCE_BYTES:
            return None
        return Record(digit, nonce, ct, mac, n)


# --------------------------------------------------------------------------
# the vault
# --------------------------------------------------------------------------
class FaceVault(object):

    def __init__(self, key, path=None, log=None):
        if not key:
            raise ValueError('key must not be empty')
        self.key = key
        self.path = path or config.DB_PATH
        self._log = log
        self.features = []      # in RAM only
        self.digits = []
        self.tags = []
        self.rejected = 0       # records refused by the MAC check

    # -- identity ------------------------------------------------------
    def person_tag(self, feature):
        '''One-way, keyed identifier for a feature vector (8 hex characters).'''
        digest = crypto.hmac_sha256(self.key, b'person|' + _pack(feature))
        return crypto.hexlify(digest)[:16]

    # -- persistence ---------------------------------------------------
    def _seal(self, feature, digit):
        plain = _pack(feature)
        nonce, _ = entropy_bytes(NONCE_BYTES)
        ct = crypto.xor_bytes(plain, crypto.keystream(self.key, nonce,
                                                      len(plain)))
        mac = crypto.hmac_sha256(self.key, nonce + ct)[:MAC_BYTES]
        return Record(digit, nonce, ct, mac, len(feature))

    def _open(self, record):
        expect = crypto.hmac_sha256(self.key, record.nonce + record.ct)[:MAC_BYTES]
        if crypto.hexlify(expect) != crypto.hexlify(record.mac):
            return None
        plain = crypto.xor_bytes(record.ct,
                                 crypto.keystream(self.key, record.nonce,
                                                  len(record.ct)))
        return _unpack(plain, record.n)

    def load(self):
        '''Read and verify the registry.  Bad records are counted, not raised.'''
        self.features, self.digits, self.tags = [], [], []
        self.rejected = 0
        try:
            f = open(self.path, 'r')
        except Exception:
            return 0
        try:
            for line in f:
                if not line or line.startswith('#'):
                    continue
                rec = Record.parse(line)
                if rec is None:
                    continue
                feature = self._open(rec)
                if feature is None:
                    self.rejected += 1
                    continue
                self.features.append(feature)
                self.digits.append(rec.digit)
                self.tags.append(self.person_tag(feature))
        finally:
            f.close()
        if self._log:
            self._log('event=load count=%d rejected=%d'
                      % (len(self.features), self.rejected))
        return len(self.features)

    def save(self):
        '''Rewrite the whole registry.  Small n, so this is cheap and atomic-ish.'''
        lines = [COMMENT]
        for i in range(len(self.features)):
            lines.append(self._seal(self.features[i], self.digits[i]).line())
        with open(self.path, 'w') as f:
            for line in lines:
                f.write(line + '\n')
        return len(self.features)

    # -- mutation ------------------------------------------------------
    def add(self, feature, digit):
        self.features.append(list(feature))
        self.digits.append(int(digit) % 10)
        tag = self.person_tag(feature)
        self.tags.append(tag)
        return tag

    def remove(self, index):
        if 0 <= index < len(self.features):
            del self.features[index]
            del self.digits[index]
            del self.tags[index]
            return True
        return False

    def wipe(self):
        '''Delete every record.  The key is kept, so the file is a valid empty db.'''
        self.features, self.digits, self.tags = [], [], []
        try:
            with open(self.path, 'w') as f:
                f.write(COMMENT)
        except Exception:
            pass

    def destroy_key(self, key_path=None):
        '''Erase the key: every stored record becomes permanently unreadable.'''
        key_path = key_path or config.KEY_PATH
        try:
            os_mod.remove(key_path)
            return True
        except Exception:
            return False

    # -- queries -------------------------------------------------------
    def count(self):
        return len(self.features)

    def digit_at(self, index):
        return self.digits[index]

    def audit(self):
        '''(tag, digit) pairs, safe to print or log.'''
        return [(self.tags[i], self.digits[i]) for i in range(len(self.tags))]
