#!/usr/bin/env python3
"""Write synthetic scientific fixture files into each directory given (runs in a disposable container).

  mkfixture.py <label> <dir> [<label> <dir> ...]
Creates table.csv, matrix.npy, array.h5, mmap.bin, notes.txt and a marker file
RI2-MARKER-<label>.txt. Deterministic content; small (about 2 MB per directory).
"""
import os
import sys

import h5py
import numpy as np

args = sys.argv[1:]
for label, d in zip(args[::2], args[1::2]):
    rng = np.random.default_rng(abs(hash(label)) % (2 ** 32))
    with open(os.path.join(d, "table.csv"), "w") as f:
        f.write("group,value\n")
        for i in range(2000):
            f.write(f"g{i % 7},{i % 13}\n")
    np.save(os.path.join(d, "matrix.npy"), rng.random((256, 256)))
    with h5py.File(os.path.join(d, "array.h5"), "w") as h:
        h.create_dataset("x", data=np.arange(10000, dtype="float64").reshape(100, 100))
    np.arange(65536, dtype="float64").tofile(os.path.join(d, "mmap.bin"))
    with open(os.path.join(d, "notes.txt"), "w") as f:
        f.write(f"synthetic research note for {label}\n")
    with open(os.path.join(d, f"RI2-MARKER-{label}.txt"), "w") as f:
        f.write(f"RI2 synthetic marker {label}\n")
print("ok")
