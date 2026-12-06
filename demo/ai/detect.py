#!/usr/bin/env python3
"""Find the vehicles in a run of video frames with YOLOX, on ONNX Runtime.

    detect.py MODEL.onnx FRAMES.rgb N W H [OUT.json]

FRAMES.rgb holds N raw RGB frames of W x H, already scaled to fit the model's
416 x 416 input. An ordinary Linux program: it knows nothing about QNX.
"""
import json
import platform
import sys
import time

import numpy as np
import onnxruntime as ort

SIZE, SCORE, IOU = 416, 0.35, 0.45
NAMES = {2: "car", 3: "motorcycle", 5: "bus", 7: "truck"}


def decode(out):
    """Grid offsets to boxes, as YOLOX's demo does."""
    grids, strides = [], []
    for s in (8, 16, 32):
        n = SIZE // s
        y, x = np.meshgrid(np.arange(n), np.arange(n), indexing="ij")
        grids.append(np.stack((x, y), 2).reshape(-1, 2))
        strides.append(np.full((n * n, 1), s))
    g, s = np.concatenate(grids), np.concatenate(strides)
    xy, wh = (out[:, :2] + g) * s, np.exp(out[:, 2:4]) * s
    return np.concatenate((xy - wh / 2, xy + wh / 2), 1), out[:, 4:5] * out[:, 5:]


def boxes(out, w, h):
    box, score = decode(out)
    cls = list(NAMES)
    s = score[:, cls]
    best, conf = s.argmax(1), s.max(1)
    order = np.argsort(-conf * (conf > SCORE))[: int((conf > SCORE).sum())]
    keep = []
    for i in order:
        a = box[i]
        ok = True
        for j in keep:
            b = box[j]
            iw = min(a[2], b[2]) - max(a[0], b[0])
            ih = min(a[3], b[3]) - max(a[1], b[1])
            if iw > 0 and ih > 0:
                u = (a[2] - a[0]) * (a[3] - a[1]) + (b[2] - b[0]) * (b[3] - b[1]) - iw * ih
                if iw * ih / u > IOU:
                    ok = False
                    break
        if ok:
            keep.append(i)
    return [[NAMES[cls[best[i]]], round(float(conf[i]), 3)]
            + [round(float(v), 4) for v in np.clip(box[i] / [w, h, w, h], 0, 1)] for i in keep]


def main():
    model, frames = sys.argv[1:3]
    n, w, h = map(int, sys.argv[3:6])
    raw = np.fromfile(frames, np.uint8).reshape(n, h, w, 3)
    opt = ort.SessionOptions()
    opt.intra_op_num_threads = 2
    sess = ort.InferenceSession(model, opt, providers=["CPUExecutionProvider"])
    name = sess.get_inputs()[0].name
    print(f"onnxruntime {ort.__version__} on {platform.system()} {platform.release()}", flush=True)
    result = []
    for i, f in enumerate(raw):
        x = np.full((SIZE, SIZE, 3), 114, np.float32)
        x[:h, :w] = f[:, :, ::-1]
        t = time.time()
        out = sess.run(None, {name: x.transpose(2, 0, 1)[None]})[0][0]
        ms = (time.time() - t) * 1000
        b = boxes(out, w, h)
        result.append(b)
        count = {}
        for k, *_ in b:
            count[k] = count.get(k, 0) + 1
        print(f"frame {i + 1}/{n}: " + (", ".join(f"{v} {k}" for k, v in count.items()) or "none") + f"  {ms:.0f} ms", flush=True)
    if len(sys.argv) > 6:
        json.dump(result, open(sys.argv[6], "w"))


main()
