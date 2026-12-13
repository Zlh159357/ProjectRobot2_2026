'''
protocol.py - the serial frame format shared by the K210 and the micro:bit.

Kept in its own module, with no hardware imports, so that the parser can be
tested on a laptop.  A parser bug here would show the wrong person's number,
which is the most visible failure the system can have.

Frame
    $ 08 Y nn , #     recognised, person nn
    $ 08 N , #        face present, not enrolled
    #                 no face
'''

START = '$'
END = '#'
FIELD = ','
TYPE_PERSON = '08'

KIND_PERSON = 'person'
KIND_UNKNOWN = 'unknown'
KIND_NONE = 'none'


def parse(frame):
    '''Return (kind, value) for one frame body (without the $ and #).'''
    if not frame:
        return KIND_NONE, None
    body = frame
    if body.startswith(TYPE_PERSON):
        body = body[len(TYPE_PERSON):]
    body = body.split(FIELD)[0]
    if not body:
        return KIND_NONE, None

    head = body[0]
    if head == 'N':
        return KIND_UNKNOWN, None
    if head == 'Y':
        digits = body[1:]
        if digits and digits.isdigit():
            return KIND_PERSON, int(digits)
    return KIND_NONE, None


def encode(kind, value=None):
    '''Build a frame from a kind and an optional person number.'''
    if kind == KIND_PERSON and value is not None:
        return '%s%sY%02d%s%s' % (START, TYPE_PERSON, int(value) % 100, FIELD, END)
    if kind == KIND_UNKNOWN:
        return '%s%sN%s%s' % (START, TYPE_PERSON, FIELD, END)
    return END


class Reader(object):
    '''Incremental frame reader for a byte stream that arrives in chunks.

    The UART delivers whatever it has, which may be half a frame.  The reader
    holds the partial tail until the terminator arrives, so a split frame is
    assembled rather than dropped or, worse, misread.
    '''

    def __init__(self, limit=32):
        self.buffer = ''
        self.limit = limit

    def feed(self, chunk):
        '''Add bytes or text; return a list of complete frame bodies.'''
        if not chunk:
            return []
        if not isinstance(chunk, str):
            try:
                chunk = chunk.decode('utf-8')
            except Exception:
                return []
        self.buffer += chunk
        if len(self.buffer) > self.limit:
            self.buffer = self.buffer[-self.limit:]

        out = []
        while START in self.buffer and END in self.buffer:
            start = self.buffer.index(START)
            end = self.buffer.index(END, start)
            out.append(self.buffer[start + 1:end])
            self.buffer = self.buffer[end + 1:]
        # Anything before the first start marker is noise.
        if START not in self.buffer:
            self.buffer = ''
        return out
