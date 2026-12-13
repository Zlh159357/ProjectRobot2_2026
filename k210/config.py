'''
config.py - one place for every tunable constant.

The values below are the ones that were actually used on the robot.  They are
collected here so that a reader can see the whole configuration at once, and so
that a change of threshold or path does not require editing the application.
'''

# ---------------------------------------------------------------- models ----
# The four kmodels shipped with the course kit, on the SD card.
MODEL_DIR = '/sd/KPU'
MODEL_FACE_DETECT = MODEL_DIR + '/yolo_face_detect/face_detect_320x240.kmodel'
MODEL_LANDMARK5 = MODEL_DIR + '/face_recognization/ld5.kmodel'
MODEL_FEATURE = MODEL_DIR + '/face_recognization/feature_extraction.kmodel'

# YOLOv2 anchors for the 320x240 face model, in the order the network expects.
ANCHORS = (0.1075, 0.126875, 0.126875, 0.175, 0.1465625, 0.2246875,
           0.1953125, 0.25375, 0.2440625, 0.351875, 0.341875, 0.4721875,
           0.5078125, 0.6696875, 0.8984375, 1.099687, 2.129062, 2.425937)
ANCHOR_NUM = 9
DETECT_THRESHOLD = 0.7      # YOLO confidence for "this is a face at all"
NMS_VALUE = 0.2

# Face alignment target: the 5 landmark positions of the ArcFace template,
# scaled from the reference 112x112 crop down to the 64x64 network input.
FACE_PIC_SIZE = 64
DEST_POINTS_112 = ((38.2946, 51.6963), (73.5318, 51.5014), (56.0252, 71.7366),
                   (41.5493, 92.3655), (70.7299, 92.2041))

# Similarity score above which two feature vectors are the same person.
# 80.5 is the value printed in the course notes; the score is not a
# probability, so it cannot be reasoned about as one.
MATCH_THRESHOLD = 80.5

# ------------------------------------------------------------------ i/o ----
DB_PATH = '/sd/faces.db'
KEY_PATH = '/sd/face.key'
LOG_PATH = '/sd/events.log'
LCD_BACKLIGHT = True

# Serial frame sent to the micro:bit.  The kit convention is
#   $ <type> <payload> , #
# where type 08 means "person number", and the payload is either Ynn for a
# recognised person or N for "a face is present but not enrolled".
FRAME_TYPE = '08'
BAUD_RATE = 115200

# --------------------------------------------------------------- timing ----
LOOP_DELAY_MS = 5           # let the serial transmitter drain between frames
KEY_DEBOUNCE_MS = 50
LONG_PRESS_MS = 1200        # hold BOOT this long to wipe the registry
