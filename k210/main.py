'''
main.py - ProjectRobot2: face-recognition robot, K210 vision node.

The board is the K210 vision module of the TinyBit AI car.  It does four
things and nothing else:

    1. detect a face                  (YOLOv2, 320x240)
    2. align it to a canonical pose   (5 landmarks, affine warp, 64x64)
    3. describe it as a feature vector(feature_extraction.kmodel)
    4. match it and report a number   (feature_compare, then serial)

Task 1 - the numeric display - lives on the micro:bit, not here.  Task 3 -
protecting the stored templates - lives in facevault.py.

Wiring and protocol are in README.md; the design reasoning is in section 2 of
the Technical Report.

Controls on the K210 board
    BOOT key, short press     enrol the single face currently in view
    BOOT key, hold 1.2 s      wipe the registry

Serial frames sent to the micro:bit
    $08Ynn,#   recognised: person number nn (00-09)
    $08N,#     a face is present but not enrolled
    #          no face in view (heartbeat, sent every cycle)
'''

# Every import is wrapped, so that a module missing on this particular firmware
# is reported on the LCD instead of leaving a black screen. On a board with no
# serial console, "nothing happened" and "import failed" look identical, and
# that ambiguity costs hours.

_IMPORT_ERROR = None
try:
    import gc
    import time

    import image
    import lcd
    import sensor
    from maix import KPU
    from maix import GPIO
    from fpioa_manager import fm
    from board import board_info
    from modules import ybserial

    import config
    import crypto
    import facevault
except Exception as _exc:
    _IMPORT_ERROR = _exc


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def dest_points():
    '''The five canonical landmark positions, scaled to the network input.'''
    scale = config.FACE_PIC_SIZE / 112.0
    pts = []
    for px, py in config.DEST_POINTS_112:
        pts.append((int(px * scale), int(py * scale)))
    return pts


def expand_box(x, y, w, h, scale=0.08):
    '''Grow a detection box a little, then clamp it to the frame.

    The face detector is trained on tight crops; the landmark network expects a
    margin of forehead and chin, so the box is expanded before it is cut.
    '''
    x1 = int(x - scale * w)
    x2 = int(x + w + scale * w)
    y1 = int(y - scale * h)
    y2 = int(y + h + scale * h)
    x1 = x1 if x1 > 1 else 1
    y1 = y1 if y1 > 1 else 1
    x2 = x2 if x2 < 319 else 319
    y2 = y2 if y2 < 239 else 239
    return x1, y1, x2 - x1 + 1, y2 - y1 + 1


class Logger(object):
    '''Append-only event log.  Never writes a feature vector or a raw index.'''

    def __init__(self, path):
        self.path = path

    def __call__(self, line):
        try:
            print(line)
        except Exception:
            pass
        try:
            with open(self.path, 'a') as f:
                f.write(line + '\n')
        except Exception:
            pass


# --------------------------------------------------------------------------
# vision pipeline
# --------------------------------------------------------------------------
class Pipeline(object):

    def __init__(self, log):
        self.log = log
        self.dst = dest_points()

        self.feature_img = image.Image(size=(config.FACE_PIC_SIZE,
                                             config.FACE_PIC_SIZE),
                                       copy_to_fb=False)
        self.feature_img.pix_to_ai()

        self.detector = KPU()
        self.detector.load_kmodel(config.MODEL_FACE_DETECT)
        self.detector.init_yolo2(
            config.ANCHORS, anchor_num=config.ANCHOR_NUM,
            img_w=320, img_h=240, net_w=320, net_h=240,
            layer_w=10, layer_h=8,
            threshold=config.DETECT_THRESHOLD,
            nms_value=config.NMS_VALUE, classes=1)

        self.landmark = KPU()
        self.landmark.load_kmodel(config.MODEL_LANDMARK5)

        self.embedder = KPU()
        self.embedder.load_kmodel(config.MODEL_FEATURE)

    # -- stage 1 -------------------------------------------------------
    def detect(self, img):
        self.detector.run_with_output(img)
        return self.detector.regionlayer_yolo2()

    # -- stages 2 and 3 ------------------------------------------------
    def describe(self, img, box):
        '''Return the feature vector for one detection box, or None.

        The landmark network regresses five points in the coordinate frame of
        the cut-out face.  Those points drive an affine transform that warps
        the face onto the canonical 64x64 pose, which is what makes two photos
        of the same person comparable regardless of head tilt or distance.
        '''
        x1, y1, w, h = expand_box(box[0], box[1], box[2], box[3])
        face = img.cut(x1, y1, w, h)
        face128 = face.resize(128, 128)
        face128.pix_to_ai()

        out = self.landmark.run_with_output(face128, getlist=True)
        points = []
        for j in range(5):
            px = int(KPU.sigmoid(out[2 * j]) * w + x1)
            py = int(KPU.sigmoid(out[2 * j + 1]) * h + y1)
            points.append((px, py))

        transform = image.get_affine_transform(points, self.dst)
        image.warp_affine_ai(img, self.feature_img, transform)
        feature = self.embedder.run_with_output(self.feature_img,
                                                get_feature=True)

        del face, face128, points, out
        return feature

    # -- stage 4 -------------------------------------------------------
    def best_match(self, feature, registry):
        '''Return (index, score) of the closest enrolled person, or (-1, 0).'''
        best_index = -1
        best_score = 0.0
        for j in range(len(registry)):
            score = self.detector.feature_compare(registry[j], feature)
            if score > best_score:
                best_score = score
                best_index = j
        return best_index, best_score


# --------------------------------------------------------------------------
# application
# --------------------------------------------------------------------------
class Robot(object):

    def __init__(self):
        self.log = Logger(config.LOG_PATH)
        self.serial = ybserial()
        self.pipeline = Pipeline(self.log)
        self.vault = None
        self.key_origin = '?'

        self.frames = 0
        self.matches = 0
        self.denials = 0
        self.press_start = None
        self.enrol_pending = False
        self.message = 'N'

    # -- setup ---------------------------------------------------------
    def boot(self):
        lcd.init()
        sensor.reset()
        sensor.set_pixformat(sensor.RGB565)
        sensor.set_framesize(sensor.QVGA)
        sensor.skip_frames(time=100)
        self.clock = time.clock()

        key, origin = facevault.load_or_create_key(log=self.log)
        self.key_origin = origin
        self.vault = facevault.FaceVault(key, log=self.log)
        loaded = self.vault.load()
        self.log('event=boot enrolled=%d key=%s' % (loaded, origin))

        fm.register(board_info.BOOT_KEY, fm.fpioa.GPIOHS0)
        self.key = GPIO(GPIO.GPIOHS0, GPIO.IN)

    # -- key handling --------------------------------------------------
    def poll_key(self):
        '''Read the BOOT key.  Deliberately polled, not interrupt-driven.

        An interrupt handler would have to do the enrolment, which needs the
        camera and the KPU; that is not something to attempt inside an ISR.
        Polling costs one register read per frame and keeps all work on the
        main loop.
        '''
        level = self.key.value()
        now = time.ticks_ms()
        if level == 0:
            if self.press_start is None:
                self.press_start = now
            return
        if self.press_start is None:
            return
        held = time.ticks_ms() - self.press_start
        self.press_start = None
        if held >= config.LONG_PRESS_MS:
            self.wipe()
        elif held >= 20:                       # ignore contact bounce
            self.enrol_pending = True

    def wipe(self):
        self.vault.wipe()
        self.log('event=wipe count=0')
        self.flash('registry wiped', ok=False)

    def enrol(self, feature):
        digit = self.vault.count() % 10
        tag = self.vault.add(feature, digit)
        try:
            self.vault.save()
        except Exception:
            self.log('event=save_failed')
        self.log('event=enrol digit=%d tag=%s count=%d'
                 % (digit, tag[:4], self.vault.count()))
        self.flash('enrolled %02d' % digit, ok=True)

    def flash(self, text, ok=True):
        '''Draw a short confirmation on the bottom of the LCD.'''
        colour = (0, 255, 0) if ok else (255, 140, 0)
        self._flash_text = text
        self._flash_colour = colour
        self._flash_until = time.ticks_ms() + 1200

    # -- recognition ---------------------------------------------------
    def recognise(self, feature):
        index, score = self.pipeline.best_match(feature, self.vault.features)
        if index >= 0 and score > config.MATCH_THRESHOLD:
            self.matches += 1
            return self.vault.digit_at(index), score, True
        self.denials += 1
        return None, score, False

    # -- one frame -----------------------------------------------------
    def step(self):
        gc.collect()
        self.clock.tick()
        img = sensor.snapshot()
        self.frames += 1
        fps = self.clock.fps()

        boxes = self.pipeline.detect(img)
        face_count = len(boxes)
        self.message = 'N'

        for box in boxes:
            feature = self.pipeline.describe(img, box)
            if feature is None:
                continue

            digit, score, matched = self.recognise(feature)

            if matched:
                img.draw_rectangle(box[0], box[1], box[2], box[3],
                                   color=(0, 255, 0))
                self.message = 'Y%02d' % digit
                img.draw_string(0, 195, 'person %02d  score %2.1f'
                                % (digit, score), color=(0, 255, 0), scale=2)
            else:
                img.draw_rectangle(box[0], box[1], box[2], box[3],
                                   color=(255, 255, 255))
                img.draw_string(0, 195, 'unknown  score %2.1f' % score,
                                color=(255, 0, 0), scale=2)

            # Enrolment takes the only face on screen.  Two faces would make
            # the index ambiguous, which is a data-integrity problem rather
            # than a user-interface one, so it is refused.
            if self.enrol_pending:
                if face_count == 1:
                    self.enrol(feature)
                else:
                    self.flash('one face only', ok=False)
                self.enrol_pending = False
            del feature

        self.draw_hud(img, fps, face_count)
        lcd.display(img)
        self.send(face_count)

    def draw_hud(self, img, fps, face_count):
        img.draw_string(0, 0, '%2.1f fps' % fps, color=(0, 60, 255), scale=2)
        img.draw_string(0, 25, 'enrolled %d  rejects %d'
                        % (self.vault.count(), self.vault.rejected),
                        color=(255, 255, 0), scale=2)
        img.draw_string(0, 215, 'BOOT: enrol   hold: wipe',
                        color=(255, 120, 0), scale=1.6)
        if getattr(self, '_flash_until', 0) > time.ticks_ms():
            img.draw_string(0, 165, self._flash_text,
                            color=self._flash_colour, scale=2)

    def send(self, face_count):
        '''Report to the micro:bit.

        The frame carries the number the robot is about to display, not the
        feature vector and not an internal index, so sniffing the UART gains
        nothing that a person watching the display does not already see.
        '''
        if face_count == 0:
            self.serial.send('#')
            return
        frame = '$%s%s,#' % (config.FRAME_TYPE, self.message)
        self.serial.send(frame)
        time.sleep_ms(config.LOOP_DELAY_MS)

    # -- main ----------------------------------------------------------
    def run(self):
        self.boot()
        while True:
            self.poll_key()
            self.step()


def _show_fatal(exc):
    """Draw the failure on the LCD.

    This is the last resort: it uses only lcd and image, the two modules the
    vendor's own splash screen proved are present, and it swallows its own
    errors so that a broken display cannot turn a diagnosable fault into a
    crash loop.
    """
    try:
        import lcd
        import image
        lcd.init()
        width = lcd.width()
        height = lcd.height()
        canvas = image.Image(size=(width, height))
        canvas.draw_rectangle((0, 0, width, height), fill=True, color=(0, 0, 0))
        text = "FATAL: " + repr(exc)
        y = 4
        for start in range(0, len(text), 38):
            canvas.draw_string(2, y, text[start:start + 38],
                               color=(255, 80, 80), scale=1, mono_space=0)
            y += 12
            if y > height - 30:
                break
        canvas.draw_string(2, height - 14, "photograph this screen",
                           color=(255, 200, 0), scale=1, mono_space=0)
        lcd.display(canvas)
    except Exception:
        pass


def main():
    Robot().run()


if _IMPORT_ERROR is not None:
    _show_fatal(_IMPORT_ERROR)
else:
    try:
        main()
    except Exception as _exc:
        _show_fatal(_exc)
