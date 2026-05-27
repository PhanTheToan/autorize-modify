#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
build_jar.py  --  Build Autorize.jar for Burp Suite Professional

Requirements
------------
* Python 2.7 or 3.x (to run this script)
* Java JDK 8+  (javac and jar commands must be on PATH)
* Jython Standalone JAR 2.7.x
  Download: https://www.jython.org/download
  Name it:  jython-standalone.jar  and place it next to this script,
  OR pass its path as the first argument:
      python build_jar.py /path/to/jython-standalone-2.7.3.jar

Output
------
  dist/Autorize.jar   (self-contained, ~45 MB with Jython included)

Loading in Burp Suite Professional
-----------------------------------
  Extender > Extensions > Add
  Extension type : Java
  Extension file : dist/Autorize.jar
  (No Jython configuration needed -- it is bundled inside the JAR)
"""

import os
import sys
import shutil
import zipfile
import subprocess
import tempfile
import glob

ROOT     = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(ROOT, 'dist')
JAVA_SRC = os.path.join(ROOT, 'java_src')

PACKAGES = ['gui', 'authorization', 'helpers']

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def run(cmd, cwd=None, check=True):
    """Run a shell command, print output, raise on error."""
    print("  $ " + " ".join(cmd))
    result = subprocess.call(cmd, cwd=cwd)
    if check and result != 0:
        raise RuntimeError("Command failed with exit code {}".format(result))
    return result


def which(name):
    """Find executable on PATH."""
    for path_dir in os.environ.get('PATH', '').split(os.pathsep):
        candidate = os.path.join(path_dir, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        if sys.platform == 'win32':
            for ext in ['.exe', '.cmd', '.bat']:
                c2 = candidate + ext
                if os.path.isfile(c2):
                    return c2
    return None


def find_jdk_tool(tool):
    """Locate javac / jar on PATH or common JDK locations."""
    found = which(tool)
    if found:
        return found

    # Windows: search Program Files
    if sys.platform == 'win32':
        for base in [r'C:\Program Files\Java', r'C:\Program Files\Eclipse Adoptium',
                     r'C:\Program Files\Microsoft', r'C:\Program Files\OpenJDK']:
            if os.path.isdir(base):
                for jdk in sorted(os.listdir(base), reverse=True):
                    candidate = os.path.join(base, jdk, 'bin', tool + '.exe')
                    if os.path.isfile(candidate):
                        return candidate

    # macOS / Linux: search /usr/lib/jvm
    for base in ['/usr/lib/jvm', '/usr/local/lib/jvm', '/Library/Java/JavaVirtualMachines']:
        if os.path.isdir(base):
            for jvm in sorted(os.listdir(base), reverse=True):
                for sub in ['Contents/Home/bin', 'bin']:
                    candidate = os.path.join(base, jvm, sub, tool)
                    if os.path.isfile(candidate):
                        return candidate

    return None


def find_jython_jar(explicit=None):
    """Return path to jython-standalone-*.jar or None."""
    if explicit and os.path.isfile(explicit):
        return explicit

    candidates = (
        glob.glob(os.path.join(ROOT, 'jython-standalone*.jar')) +
        glob.glob(os.path.join(ROOT, 'jython*.jar')) +
        glob.glob(os.path.join(os.path.expanduser('~'), 'Downloads', 'jython*.jar'))
    )
    if candidates:
        return sorted(candidates)[-1]

    return None


def collect_package_files():
    """Yield (archive_path, filesystem_path) for every .py file in PACKAGES."""
    for pkg in PACKAGES:
        pkg_dir = os.path.join(ROOT, pkg)
        if not os.path.isdir(pkg_dir):
            print("  WARNING: package directory not found: {}".format(pkg_dir))
            continue
        for dirpath, _dirnames, filenames in os.walk(pkg_dir):
            for fname in filenames:
                if fname.endswith('.py'):
                    fspath = os.path.join(dirpath, fname)
                    arcpath = os.path.relpath(fspath, ROOT).replace('\\', '/')
                    yield arcpath, fspath


def build_package_zip(dest_path):
    """Create autorize_packages.zip containing all package .py files."""
    with zipfile.ZipFile(dest_path, 'w', zipfile.ZIP_DEFLATED) as zf:
        for arcpath, fspath in collect_package_files():
            zf.write(fspath, arcpath)
            print("  + {}".format(arcpath))
    size_kb = os.path.getsize(dest_path) / 1024.0
    print("  autorize_packages.zip: {:.1f} KB".format(size_kb))


def build_jar(jython_jar, javac_cmd, jar_cmd):
    """Compile Java source and package everything into dist/Autorize.jar."""

    # ------------------------------------------------------------------ #
    # Step 1: Prepare output directory
    # ------------------------------------------------------------------ #
    if os.path.exists(DIST_DIR):
        shutil.rmtree(DIST_DIR)
    os.makedirs(DIST_DIR)

    build_tmp = tempfile.mkdtemp(prefix='autorize_build_')
    try:
        _build(jython_jar, javac_cmd, jar_cmd, build_tmp)
    finally:
        shutil.rmtree(build_tmp, ignore_errors=True)


def _build(jython_jar, javac_cmd, jar_cmd, build_tmp):
    classes_dir  = os.path.join(build_tmp, 'classes')
    exploded_dir = os.path.join(build_tmp, 'exploded')  # for fat-jar assembly
    os.makedirs(classes_dir)
    os.makedirs(exploded_dir)

    # ------------------------------------------------------------------ #
    # Step 2: Compile BurpExtender.java
    # ------------------------------------------------------------------ #
    print("\n[2/5] Compiling Java source...")
    java_files = []
    for dirpath, _dirs, files in os.walk(JAVA_SRC):
        for f in files:
            if f.endswith('.java'):
                java_files.append(os.path.join(dirpath, f))

    run([javac_cmd,
         '-source', '8', '-target', '8',
         '-cp', jython_jar,
         '-d', classes_dir] + java_files)

    # ------------------------------------------------------------------ #
    # Step 3: Build Python packages ZIP
    # ------------------------------------------------------------------ #
    print("\n[3/5] Packaging Python modules...")
    pkg_zip = os.path.join(build_tmp, 'autorize_packages.zip')
    build_package_zip(pkg_zip)

    # ------------------------------------------------------------------ #
    # Step 4: Assemble fat JAR contents
    #   - Extract Jython standalone into exploded_dir
    #   - Overlay our compiled class(es) and resources
    # ------------------------------------------------------------------ #
    print("\n[4/5] Assembling JAR contents...")

    print("  Extracting Jython standalone ({:.1f} MB)...".format(
        os.path.getsize(jython_jar) / 1024.0 / 1024.0))

    # Extract Jython JAR (it IS a ZIP)
    with zipfile.ZipFile(jython_jar, 'r') as jz:
        jz.extractall(exploded_dir)

    # Remove Jython's own META-INF/MANIFEST.MF -- we'll write ours
    mf_path = os.path.join(exploded_dir, 'META-INF', 'MANIFEST.MF')
    if os.path.exists(mf_path):
        os.remove(mf_path)

    # Overlay our compiled classes  (burp/BurpExtender.class + stubs)
    for dirpath, _dirs, files in os.walk(classes_dir):
        for f in files:
            src = os.path.join(dirpath, f)
            rel = os.path.relpath(src, classes_dir).replace('\\', '/')
            dst = os.path.join(exploded_dir, rel.replace('/', os.sep))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            print("  class: {}".format(rel))

    # Place resources at JAR root
    shutil.copy2(pkg_zip, os.path.join(exploded_dir, 'autorize_packages.zip'))
    print("  resource: autorize_packages.zip")

    main_py_src = os.path.join(ROOT, 'Autorize.py')
    main_py_dst = os.path.join(exploded_dir, 'Autorize.py')
    shutil.copy2(main_py_src, main_py_dst)
    print("  resource: Autorize.py")

    # Write MANIFEST.MF
    manifest_dir = os.path.join(exploded_dir, 'META-INF')
    os.makedirs(manifest_dir, exist_ok=True)
    with open(os.path.join(manifest_dir, 'MANIFEST.MF'), 'w') as mf:
        mf.write(
            "Manifest-Version: 1.0\n"
            "Created-By: Autorize build_jar.py\n"
            "Extension-Name: Autorize\n"
            "Extension-Version: 1.9.4\n"
            "\n"
        )

    # ------------------------------------------------------------------ #
    # Step 5: Pack everything into dist/Autorize.jar using Python's zipfile
    # (avoids dependency on the jar command for the large assembly step)
    # ------------------------------------------------------------------ #
    print("\n[5/5] Creating dist/Autorize.jar...")
    out_jar = os.path.join(DIST_DIR, 'Autorize.jar')
    count = 0
    with zipfile.ZipFile(out_jar, 'w', zipfile.ZIP_DEFLATED) as zf:
        for dirpath, _dirs, files in os.walk(exploded_dir):
            for fname in files:
                fpath = os.path.join(dirpath, fname)
                arcname = os.path.relpath(fpath, exploded_dir).replace('\\', '/')
                # Store .class files uncompressed for faster JVM loading
                compress = zipfile.ZIP_STORED if arcname.endswith('.class') else zipfile.ZIP_DEFLATED
                zf.write(fpath, arcname, compress_type=compress)
                count += 1

    size_mb = os.path.getsize(out_jar) / 1024.0 / 1024.0
    print("  Written {} entries, {:.1f} MB".format(count, size_mb))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    explicit_jython = sys.argv[1] if len(sys.argv) > 1 else None

    print("=" * 60)
    print("  Autorize JAR Builder")
    print("=" * 60)

    # Locate JDK tools
    print("\n[1/5] Locating build tools...")
    javac = find_jdk_tool('javac')
    jar   = find_jdk_tool('jar')

    if not javac:
        sys.exit(
            "\nERROR: javac not found.\n"
            "Install a JDK (Java 8+) and ensure its bin/ is on PATH.\n"
            "  Windows: https://adoptium.net/\n"
            "  macOS:   brew install openjdk\n"
            "  Linux:   sudo apt install default-jdk\n"
        )
    print("  javac: {}".format(javac))
    if jar:
        print("  jar  : {}".format(jar))

    jython_jar = find_jython_jar(explicit_jython)
    if not jython_jar:
        sys.exit(
            "\nERROR: Jython standalone JAR not found.\n"
            "Download from: https://www.jython.org/download\n"
            "  Choose 'Jython Standalone' (jython-standalone-2.7.x.jar)\n"
            "  Then either:\n"
            "    a) Place it next to build_jar.py  (rename to jython-standalone.jar)\n"
            "    b) Pass its path:  python build_jar.py /path/to/jython-standalone.jar\n"
        )
    print("  Jython: {}".format(jython_jar))

    build_jar(jython_jar, javac, jar)

    print()
    print("=" * 60)
    print("  dist/Autorize.jar is ready!")
    print()
    print("  To load in Burp Suite Professional:")
    print("  1. Extender > Extensions > Add")
    print("  2. Extension type : Java")
    print("  3. Extension file : dist/Autorize.jar")
    print("  4. Click Next")
    print()
    print("  NO Jython configuration required --")
    print("  Jython is bundled inside the JAR.")
    print("=" * 60)


if __name__ == '__main__':
    main()
