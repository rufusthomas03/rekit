import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))   # the repo root, so `import rekit` works without installing
sys.path.insert(0, HERE)                    # so tests can `import builders`
