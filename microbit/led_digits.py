'''
led_digits.py - Task 1: display numbers on the micro:bit 5x5 LED matrix.

A monochrome 5x5 matrix cannot hold a conventional 5x7 font, so the glyphs are
designed for the display rather than scaled down to it.  Each glyph is a string
of five rows of five characters, using '9' for a lit LED and '0' for an unlit
one, separated by colons.  That is exactly the format the micro:bit `Image`
constructor accepts, so no conversion step is needed at run time.
'''

DIGITS = {
    '0': '09990:90009:90009:90009:09990',
    '1': '00900:09900:00900:00900:09990',
    '2': '09990:90009:00090:00900:99999',
    '3': '99990:00009:09990:00009:99990',
    '4': '00090:00990:09090:99999:00090',
    '5': '99999:90000:99990:00009:99990',
    '6': '00990:09000:99990:90009:09990',
    '7': '99999:00009:00090:00900:09000',
    '8': '09990:90009:09990:90009:09990',
    '9': '09990:90009:09999:00090:09900',
}

# Non-digit states.  Four distinct shapes, because a user has to be able to
# tell "nobody is there" from "somebody is there but not enrolled".
SYMBOLS = {
    'no_face': '90909:09990:99999:09990:90909',
    'denied':  '90009:09090:00900:09090:90009',
    'seen':    '00000:00900:09990:00900:00000',
}

GLYPH_MS = 420       # how long each digit of a two-digit value is held
GAP_MS = 90


def show_number(display, sleep, value):
    '''Render *value* (0-99).  Two-digit values are shown one glyph at a time.'''
    text = '%02d' % (int(value) % 100)
    if text[0] == '0':
        display.show(DIGITS[text[1]])
        return text[1]
    for ch in text:
        display.show(DIGITS[ch])
        sleep(GLYPH_MS)
        display.clear()
        sleep(GAP_MS)
    return text


def show_symbol(display, name):
    if name in SYMBOLS:
        display.show(SYMBOLS[name])
        return name
    return None
