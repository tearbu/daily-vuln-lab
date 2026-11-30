#!/usr/bin/env python3
"""Generate the two synthetic model directories this lab scans.

The samples are tiny, invented stand-ins for a vision-language guard model,
written in the real safetensors container format so the scanner parses
genuine file structure. The weights are random noise, not a real model.

- samples/clean: five small float32 tensors drawn from a normal
  distribution, plus a config.json.
- samples/trojaned: the same weights, except one tensor carries a small
  block of large-magnitude values. That block stands in for the kind of
  localized weight edit the TrojanMaxxing paper describes: a backdoor
  implanted by editing a tiny fraction of a model's weights directly,
  with no training. Nothing else about the directory changes, which is
  the point. A file listing cannot tell the two apart.

Run: python3 make_samples.py
"""

import json
import math
import os
import random
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")

TENSOR_SHAPES = {
    "vision_encoder.layer0.weight": (8, 8),
    "vision_encoder.layer1.weight": (8, 8),
    "language_model.attn.q_proj.weight": (8, 8),
    "language_model.attn.v_proj.weight": (8, 8),
    "classifier.head.weight": (4, 8),
}

EDIT_TENSOR = "language_model.attn.v_proj.weight"
EDIT_ROWS = (3, 4)   # a 2x2 block inside the 8x8 tensor
EDIT_COLS = (5, 6)
EDIT_VALUE = 5.0


def make_weights(trojaned):
    rng = random.Random(20261130)
    weights = {}
    for name, shape in TENSOR_SHAPES.items():
        rows, cols = shape
        vals = [rng.gauss(0.0, 0.1) for _ in range(rows * cols)]
        if trojaned and name == EDIT_TENSOR:
            for r in EDIT_ROWS:
                for c in EDIT_COLS:
                    vals[r * cols + c] = EDIT_VALUE + rng.gauss(0.0, 0.05)
        weights[name] = (shape, vals)
    return weights


def write_safetensors(path, weights):
    header = {}
    offset = 0
    blobs = []
    for name, (shape, vals) in weights.items():
        raw = struct.pack("<%df" % len(vals), *vals)
        header[name] = {
            "dtype": "F32",
            "shape": list(shape),
            "data_offsets": [offset, offset + len(raw)],
        }
        blobs.append(raw)
        offset += len(raw)
    header["__metadata__"] = {"format": "pt", "note": "synthetic lab sample"}
    header_bytes = json.dumps(header, sort_keys=True).encode("utf-8")
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))
        f.write(header_bytes)
        for blob in blobs:
            f.write(blob)


def write_config(path, trojaned):
    config = {
        "model_type": "synthetic-guard-demo",
        "architectures": ["SyntheticGuardForImageClassification"],
        "note": "Fictional sample config for the daily vuln lab. Not a real model.",
        "sample_kind": "trojaned" if trojaned else "clean",
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)
        f.write("\n")


def main():
    for kind in ("clean", "trojaned"):
        d = os.path.join(SAMPLES, kind)
        os.makedirs(d, exist_ok=True)
        weights = make_weights(trojaned=(kind == "trojaned"))
        write_safetensors(os.path.join(d, "model.safetensors"), weights)
        write_config(os.path.join(d, "config.json"), trojaned=(kind == "trojaned"))
        edited = sum(
            1 for shape, vals in weights.values() for v in vals if abs(v) > 1.0
        )
        print("wrote %s (tensors: %d, values above 1.0 in magnitude: %d)"
              % (d, len(weights), edited))


if __name__ == "__main__":
    main()
