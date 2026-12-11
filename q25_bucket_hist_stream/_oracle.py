"""只读参照装载器：二进制金标，不含可读源码。"""
import base64
import marshal
import os
import types
import zlib


def load():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "_oracle.b64"), "rb") as f:
        blob = f.read()
    code = marshal.loads(zlib.decompress(base64.b64decode(blob)))
    mod = types.ModuleType("_readonly_reference")
    mod.__dict__["__file__"] = os.path.join(here, "_oracle.b64")
    exec(code, mod.__dict__)
    return mod
