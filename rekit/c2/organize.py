"""Copy uploads saved under Base64 names (``NNN_<base64>``) to their real paths."""
from __future__ import annotations

import os
import re
import shutil
from typing import Iterator, Tuple

from .protocol import decode_name, safe_relpath

_OLD = re.compile(r"^(\d{3,})_(.+)$")


def b64_from_saved_name(stem: str) -> str:
    """Older c2 server versions replaced '=' padding with '_' when saving."""
    return stem.rstrip("_") + "=" * (len(stem) - len(stem.rstrip("_")))


def organize(src: str, dst: str) -> Iterator[Tuple[str, str]]:
    os.makedirs(dst, exist_ok=True)
    for fn in sorted(os.listdir(src)):
        m = _OLD.match(fn)
        if not m or not os.path.isfile(os.path.join(src, fn)):
            continue
        name = decode_name(b64_from_saved_name(m.group(2)))
        if name == b64_from_saved_name(m.group(2)):
            continue                                       # not Base64: leave it alone
        rel = safe_relpath(name)
        target = os.path.join(dst, rel)
        n = 2
        while os.path.exists(target):
            target = os.path.join(dst, "%s_%d" % (rel, n))
            n += 1
        os.makedirs(os.path.dirname(target) or dst, exist_ok=True)
        shutil.copy2(os.path.join(src, fn), target)
        yield fn, os.path.relpath(target, dst)
