# ProjectRobot2 — Face-recognition display robot

Project Semester 5 · NUIST / SETU · Zhang Lyuhao (202483890033 / 20114336)

A small robot that recognises the person in front of it and shows that
person's number on a 5×5 LED matrix. It runs entirely on the robot: a K210
vision node does the seeing, a micro:bit does the showing and drives the
wheels, and the two are joined by a single serial line.

## What it does

| Task | Description |
|---|---|
| 1 | Draw ten digits on a 5×5 matrix and display the number bound to the recognised face |
| 2 | Four-model recognition pipeline: detect → 5 landmarks → affine align → feature vector, matched against everyone enrolled |
| 3 | Enrolled faces are stored as ciphertext with a MAC, named only by a keyed hash; the key is a separate device file, and wiping erases both |

## Repository layout

```
k210/        runtime that boots from the SD card root
  main.py        pipeline, robot loop, key handling, HUD
  config.py      paths, thresholds, pins
  crypto.py      SHA-256, HMAC-SHA256, keystream, XOR
  facevault.py   sealed record format, load/save/wipe, key creation
microbit/    the display and motor node
  main.py        serial receiver with receive-pin discovery
  protocol.py    frame encode/parse, incremental reader
  led_digits.py  glyph table and rendering
tests/
  test_logic.py  86 host assertions, no hardware required
```

## Deployment

The K210 boots `/sd/main.py`, so there is no upload step:

1. Copy the four files in `k210/` to the **root** of a FAT32 microSD card.
2. Copy `KPU/` to the card root as well (see below).
3. Insert the card, power on. On first boot the robot creates `face.key`
   and an empty `faces.db`.

The micro:bit side is a plain MicroPython copy: put the three files in
`microbit/` onto the `MICROBIT` drive and press reset. The receiver probes the
plausible receive pins for 700 ms each and locks onto the one that answers,
because the receive pin differs between carrier revisions.

## Not in this repository

Model weights are vendor binaries and are deliberately not committed. They are
expected on the card at:

```
KPU/yolo_face_detect/face_detect_320x240.kmodel
KPU/face_recognization/ld5.kmodel
KPU/face_recognization/feature_extraction.kmodel
```

They ship with the TINY-BIT kit. `face.key`, `faces.db` and `events.log` are
device state and are ignored by `.gitignore`; committing the key would defeat
the point of task 3.

## Tests

```
python tests/test_logic.py
```

86 assertions covering glyph geometry, the frame parser including half frames,
SHA-256 and HMAC against `hashlib`, the keystream, vault round-trip, tamper
rejection, wrong-key rejection and wipe. No hardware needed.

## Branches

Three branches mirror the three Scrum roles used when one person took all of
them: `po`, `scrum-master` and `dev`. They are kept rather than deleted,
because the point of the exercise was the process as much as the program.
