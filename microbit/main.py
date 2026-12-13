'''
main.py - ProjectRobot2, micro:bit side: serial receiver and number display.

The K210 vision node does the recognition and reports over a two-wire serial
link.  The micro:bit does two things with what it hears:

    1. Task 1 - show the number on the 5x5 LED matrix
    2. distinguish "person nn", "somebody unknown" and "nobody there"

Which pin the link arrives on is a property of the carrier board, not of this
program: the TinyBit carrier breaks the AI module's UART out on the rings its
silkscreen marks RX and TX, and different revisions use different pins.  Rather
than hard-code one guess, the receiver spends the first few seconds of its life
looking for traffic on each plausible pair, locks onto the pair that answers,
and then runs normally.  A fixed pair can still be forced with RX_PIN / TX_PIN.

The frame format and the parser live in protocol.py, which has no hardware
imports so that it can be tested on a laptop.
'''

from microbit import (display, uart, sleep, running_time,
                      pin0, pin1, pin5, pin8, pin14, pin15, pin16)
import led_digits
import protocol

BAUD = 115200

# (tx, rx) pairs to try, most likely first.  The carrier silkscreen on the
# TinyBit board labels its UART rings P5 (TX) and P8 (RX), so that pair leads.
CANDIDATES = [
    (pin5, pin8),
    (pin1, pin0),
    (pin0, pin1),
    (pin15, pin14),
    (pin14, pin15),
    (pin16, pin15),
]

# Set either of these to an int (5, 8, 0, ...) to skip discovery entirely.
FORCE_TX = None
FORCE_RX = None

PROBE_MS = 700        # how long to listen on each candidate pair
HOLD_MS = 1500        # a face that stops being reported for this long clears


def _pins():
    table = {0: pin0, 1: pin1, 5: pin5, 8: pin8, 14: pin14, 15: pin15, 16: pin16}
    return table[FORCE_TX], table[FORCE_RX]


def discover():
    '''Return a configured uart, or None if nothing is transmitting.

    The K210 sends a heartbeat frame every cycle even when it sees no face, so
    "is anything arriving" is answerable in well under a second per candidate.
    '''
    if FORCE_TX is not None and FORCE_RX is not None:
        tx, rx = _pins()
        uart.init(baudrate=BAUD, tx=tx, rx=rx, timeout=20)
        return True

    for index, (tx, rx) in enumerate(CANDIDATES):
        # A moving bar, so it is obvious the board is still searching rather
        # than hung.  Index tells you which pair is being tried.
        display.show(led_digits.SYMBOLS['no_face'])
        try:
            uart.init(baudrate=BAUD, tx=tx, rx=rx, timeout=20)
        except Exception:
            continue
        waited = 0
        while waited < PROBE_MS:
            if uart.read():
                display.show(led_digits.SYMBOLS['seen'])
                return True
            sleep(20)
            waited += 20
    return False


def main():
    locked = discover()
    if not locked:
        # Nothing on any candidate.  Keep going with the first pair so that a
        # camera that boots slowly still gets a chance to be heard.
        tx, rx = CANDIDATES[0]
        uart.init(baudrate=BAUD, tx=tx, rx=rx, timeout=20)

    reader = protocol.Reader()
    last_seen = 0
    shown = None
    display.show(led_digits.SYMBOLS['no_face'])

    while True:
        for frame in reader.feed(uart.read()):
            kind, value = protocol.parse(frame)
            if kind == protocol.KIND_PERSON:
                led_digits.show_number(display, sleep, value)
                shown = protocol.KIND_PERSON
                last_seen = running_time()
            elif kind == protocol.KIND_UNKNOWN:
                led_digits.show_symbol(display, 'denied')
                shown = protocol.KIND_UNKNOWN
                last_seen = running_time()
            else:
                shown = protocol.KIND_NONE

        # The K210 sends '#' every cycle when it sees nothing, so a stale
        # number is cleared promptly.  The timeout also covers a pulled cable.
        if running_time() - last_seen > HOLD_MS:
            if shown is not None:
                display.clear()
                led_digits.show_symbol(display, 'no_face')
                shown = None

        sleep(20)


main()
