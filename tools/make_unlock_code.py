#!/usr/bin/env python3
"""Mint unlock codes for a paying customer - developer tool.

A customer who has paid sends you their DEVICE CODE (the app shows it
on the paywall, looks like `ODU-91A6-98B1-31F3`). You run this from the
repo and give them back the matching code. Never ship this flow as part
of the app; the app only verifies codes.

    python3 tools/make_unlock_code.py ODU-91A6-98B1-31F3
    python3 tools/make_unlock_code.py --here      # this machine (testing)

Two different codes come out, for two different fields:

  app      The ₦2,500 paywall unlock (v1.5.0+). This is the one you
           almost always want: paste it under "Already paid? Enter your
           licence code" on the paywall and the whole app opens.
  voucher  The pre-1.5.0 Vouchers add-on only. Every build that old is
           now forced to update, so you will rarely need it.

The secret lives in odu_tracker/license.py (it must, because the app
verifies codes offline). Rotate it there for a future release only if it
ever leaks - rotating invalidates every code issued before the rotation.
"""
import argparse
import hashlib
import hmac
import re
import sys

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve()
                       .parents[1]))

from odu_tracker import license as lic

# domain labels - must match odu_tracker/app_license.py and
# odu_tracker/license.py exactly, or the app rejects the code.
DOMAIN_APP = b"odu-tracker/app-unlock-v1"     # paywall / whole app
DOMAIN_VOUCHER = b"odu-tracker/unlock-v1"     # pre-1.5.0 add-on

_DEVICE_RE = re.compile(r"ODU-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}")


def _device(device_code: str) -> str:
    dev = str(device_code or "").strip().upper()
    if not _DEVICE_RE.fullmatch(dev):
        raise SystemExit(f"not a device code: {device_code!r} "
                         "(expected ODU-XXXX-XXXX-XXXX)")
    return dev


def _mint(device_code: str, domain: bytes) -> str:
    """Unlock code for a given device code (recomputes it locally)."""
    digest = hmac.new(
        lic._secret(), domain + _device(device_code).encode("utf-8"),
        hashlib.sha256).digest()
    return lic._format(digest[:8].hex().upper())


def mint_app(device_code: str) -> str:
    """The paywall unlock code: what a paying customer pastes."""
    return _mint(device_code, DOMAIN_APP)


def mint(device_code: str) -> str:
    """Legacy Vouchers add-on code (pre-1.5.0 builds only)."""
    return _mint(device_code, DOMAIN_VOUCHER)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("device_code", nargs="?",
                    help="customer device code, e.g. ODU-91A6-98B1-31F3")
    ap.add_argument("--here", action="store_true",
                    help="print this machine's device code + unlock code")
    args = ap.parse_args()

    dev = lic.device_code() if args.here else args.device_code
    if not dev:
        ap.error("pass a customer device code (or --here to test locally)")
    dev = _device(dev)

    app = mint_app(dev)
    vou = mint(dev)

    print(f"device code    : {dev}")
    print(f"APP unlock code: {app}   <- paywall, paste in ACTIVATE")
    print(f"voucher code   : {vou}   (legacy add-on, pre-1.5.0 only)")
    print()
    print("Reply template:")
    print(f"  Your unlock code is: {app}")
    print("  Open the app, tap 'Already paid? Enter your licence code',")
    print("  type it in, then ACTIVATE. The app unlocks permanently on")
    print("  this device. Keep it saved: it re-unlocks after a reinstall.")
    print("  Contact: "
          f"{lic.CONTACT_EMAIL} / TikTok @{lic.CONTACT_TIKTOK}")


if __name__ == "__main__":
    main()
