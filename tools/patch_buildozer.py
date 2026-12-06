#!/usr/bin/env python3
"""Patch buildozer so it never asks the Android SDK for a prerelease build-tools.

Why (Dec 2026): Google's SDK repo started advertising

    build-tools;38.0.0-rc1

buildozer 1.6.0's `_android_list_build_tools_versions()` parses that package
name with `packaging.version.parse()` and then stringifies it back when
calling sdkmanager:

    str(parse("38.0.0-rc1"))  ->  "38.0.0rc1"

sdkmanager has no package by that name ("Failed to find package
build-tools;38.0.0rc1"), so no build-tools/ directory is ever created and
buildozer dies at its own `_check_aidl()` with "Aidl not found, please
install it." (exit 1). Every Android CI job fails while macOS/Windows/Linux
stay green, because only this code path rewrites a version string.

The fix: skip prerelease versions when picking the newest build-tools, so
buildozer resolves the newest STABLE package (37.0.0 at time of writing).

Usage:
    python3 tools/patch_buildozer.py [path/to/buildozer/targets/android.py]

With no argument the installed buildozer is located via importlib. Fails
loudly (exit 1) when the expected code is not found, so CI never silently
ships an unpatched build. Safe to run repeatedly (idempotent).
"""
import pathlib
import sys

OLD = "            build_tools_versions.append(parse(version))"

NEW = """            # ODU Tracker CI fix: Google's SDK repo lists prerelease packages
            # such as `build-tools;38.0.0-rc1`; packaging normalises that to
            # `38.0.0rc1`, which sdkmanager cannot resolve, so the install
            # fails and buildozer then aborts at its own aidl check. Only
            # stable build-tools qualify.
            if parse(version).is_prerelease:
                continue
            build_tools_versions.append(parse(version))"""

MARKER = "# ODU Tracker CI fix"


def locate() -> pathlib.Path:
    import importlib.util

    try:
        spec = importlib.util.find_spec("buildozer.targets.android")
    except ModuleNotFoundError:
        spec = None
    if spec is None or not spec.origin:
        sys.exit(
            "ERROR: buildozer is not importable - install it first "
            "(pip install buildozer) or pass the android.py path explicitly."
        )
    return pathlib.Path(spec.origin)


def main(argv):
    path = pathlib.Path(argv[1]) if len(argv) > 1 else locate()
    if not path.is_file():
        sys.exit(f"ERROR: no such file: {path}")

    src = path.read_text(encoding="utf-8")

    if MARKER in src:
        print(f"buildozer already patched: {path}")
        return 0

    if src.count(OLD) != 1:
        sys.exit(
            f"ERROR: expected exactly one occurrence of the build-tools picker "
            f"in {path}, found {src.count(OLD)}. Upstream buildozer changed - "
            f"re-derive the patch from "
            f"_android_list_build_tools_versions() before shipping a build."
        )

    patched = src.replace(OLD, NEW)

    try:
        compile(patched, str(path), "exec")
    except SyntaxError as exc:
        sys.exit(f"ERROR: patched {path} does not compile: {exc}")

    path.write_text(patched, encoding="utf-8")
    print(f"buildozer patched (prerelease build-tools skipped): {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
