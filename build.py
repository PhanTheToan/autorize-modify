#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
build.py  --  Package Autorize for Burp Suite Professional

Creates  dist/Autorize.py  that embeds all package source files as a
base64-encoded ZIP.  When Burp loads that single file the embedded ZIP is
decoded into a temp directory and added to sys.path, so all the gui/,
authorization/ and helpers/ packages are importable without any extra files.

Usage (run with Python 2 or 3):
    python build.py

Output:
    dist/Autorize.py   <-- drop this single file into Burp Suite Pro
"""

import os
import sys
import zipfile
import base64
import shutil
import tempfile

ROOT     = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(ROOT, 'dist')

PACKAGES = ['gui', 'authorization', 'helpers']

LOADER_HEADER = '''\
#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# Autorize -- Burp Suite Extension
# Auto-generated single-file distribution.  Do not edit manually.
# Source: https://github.com/Quitten/Autorize
#

import os as _os
import sys as _sys
import base64 as _b64
import zipfile as _zf
import tempfile as _tmp

# ------------------------------------------------------------------ #
# Bootstrap: unpack embedded packages into a temp dir and add to path #
# ------------------------------------------------------------------ #
_EMBEDDED_ZIP_B64 = (
'''

LOADER_FOOTER = '''\
)

_zip_data = _b64.b64decode(_EMBEDDED_ZIP_B64.replace(b'\\n', b''))
_tmp_dir  = _tmp.mkdtemp(prefix='autorize_')

try:
    _zip_path = _os.path.join(_tmp_dir, 'autorize_packages.zip')
    with open(_zip_path, 'wb') as _f:
        _f.write(_zip_data)
    if _zip_path not in _sys.path:
        _sys.path.insert(0, _zip_path)
except Exception as _e:
    print("[Autorize] Failed to unpack embedded packages: {}".format(_e))

# Cleanup the tmp dir (not the zip itself) on extension unload is handled
# below in BurpExtender.extensionUnloaded()
_AUTORIZE_TMP_DIR = _tmp_dir
del _zip_data, _zip_path, _b64, _zf, _tmp, _tmp_dir

# ------------------------------------------------------------------ #
# End bootstrap                                                       #
# ------------------------------------------------------------------ #

'''

MAIN_SOURCE_REPLACEMENTS = [
    # Remove the relative sys.path hacks inside the packages (already in zip)
    # The main Autorize.py is loaded directly, so no substitution needed there.
]


def collect_package_files():
    """Yield (archive_path, filesystem_path) for every .py file in PACKAGES."""
    for pkg in PACKAGES:
        pkg_dir = os.path.join(ROOT, pkg)
        if not os.path.isdir(pkg_dir):
            print("WARNING: package directory not found: {}".format(pkg_dir))
            continue
        for dirpath, _dirnames, filenames in os.walk(pkg_dir):
            for fname in filenames:
                if fname.endswith('.py'):
                    fspath = os.path.join(dirpath, fname)
                    arcpath = os.path.relpath(fspath, ROOT)  # e.g. gui/tabs.py
                    yield arcpath.replace('\\', '/'), fspath


def build_package_zip():
    """Create an in-memory ZIP of all package files; return raw bytes."""
    buf_path = os.path.join(DIST_DIR, '_packages.zip')
    with zipfile.ZipFile(buf_path, 'w', zipfile.ZIP_DEFLATED) as zf:
        for arcpath, fspath in collect_package_files():
            zf.write(fspath, arcpath)
            print("  + {}".format(arcpath))
    with open(buf_path, 'rb') as f:
        data = f.read()
    os.remove(buf_path)
    return data


def encode_zip(raw_bytes):
    """Return base64-encoded bytes split into 76-char lines, as a Python bytes literal."""
    encoded = base64.b64encode(raw_bytes)
    lines = [encoded[i:i+76] for i in range(0, len(encoded), 76)]
    # Build as a concatenated bytes literal suitable for Python 2 & 3
    return 'b\'\'\n' + '\n'.join("    b'{}'".format(l.decode()) for l in lines) + "\n    b''\n"


def read_main_source():
    with open(os.path.join(ROOT, 'Autorize.py'), 'r') as f:
        return f.read()


def build():
    if os.path.exists(DIST_DIR):
        shutil.rmtree(DIST_DIR)
    os.makedirs(DIST_DIR)

    print("[1/3] Collecting package files...")
    zip_bytes = build_package_zip()
    print("      Packed {:.1f} KB".format(len(zip_bytes) / 1024.0))

    print("[2/3] Building loader...")
    encoded = encode_zip(zip_bytes)
    main_source = read_main_source()

    output = LOADER_HEADER + encoded + LOADER_FOOTER + main_source

    out_path = os.path.join(DIST_DIR, 'Autorize.py')
    with open(out_path, 'w') as f:
        f.write(output)

    print("[3/3] Written: {}".format(out_path))
    print()
    print("=" * 60)
    print("  dist/Autorize.py is ready.")
    print()
    print("  To load in Burp Suite Professional:")
    print("  1. Extender > Options > Python Environment")
    print("     Set 'Location of Jython standalone JAR'")
    print("     (download from https://www.jython.org/download)")
    print("  2. Extender > Extensions > Add")
    print("     Extension type : Python")
    print("     Extension file : <path>/dist/Autorize.py")
    print("=" * 60)


if __name__ == '__main__':
    build()
