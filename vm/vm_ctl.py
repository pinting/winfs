#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""QMP control, key typing, and OCR screen-inspection helper for the Windows 11 KVM VM."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time

DEFAULT_SOCK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "qmp.sock")

CHAR_MAP = {
    " ": ("spc", False),
    "\n": ("ret", False),
    "-": ("minus", False),
    "_": ("minus", True),
    "=": ("equal", False),
    "+": ("equal", True),
    "[": ("bracket_left", False),
    "{": ("bracket_left", True),
    "]": ("bracket_right", False),
    "}": ("bracket_right", True),
    ";": ("semicolon", False),
    ":": ("semicolon", True),
    "'": ("apostrophe", False),
    '"': ("apostrophe", True),
    ",": ("comma", False),
    "<": ("comma", True),
    ".": ("dot", False),
    ">": ("dot", True),
    "/": ("slash", False),
    "?": ("slash", True),
    "\\": ("backslash", False),
    "|": ("backslash", True),
    "!": ("1", True),
    "@": ("2", True),
    "#": ("3", True),
    "$": ("4", True),
    "%": ("5", True),
    "^": ("6", True),
    "&": ("7", True),
    "*": ("8", True),
    "(": ("9", True),
    ")": ("0", True),
}


def qmp_call(sock_path, commands):
    if not os.path.exists(sock_path):
        raise RuntimeError(f"QMP socket not found: {sock_path} (VM is not running)")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(sock_path)
        f = s.makefile("rwb", buffering=0)
        f.readline()
        f.write((json.dumps({"execute": "qmp_capabilities"}) + "\n").encode())
        cap_resp = json.loads(f.readline().decode())
        if "error" in cap_resp:
            raise RuntimeError(f"qmp_capabilities failed: {cap_resp}")
        results = []
        for cmd in commands:
            f.write((json.dumps(cmd) + "\n").encode())
            while True:
                line = f.readline()
                if not line:
                    raise RuntimeError("QMP closed unexpectedly")
                msg = json.loads(line.decode())
                if "event" in msg:
                    continue
                results.append(msg)
                break
        return results


def send_combo(sock_path, keys):
    payload = [{"type": "qcode", "data": k} for k in keys]
    return qmp_call(sock_path, [{"execute": "send-key", "arguments": {"keys": payload}}])[0]


def type_text(sock_path, text):
    for ch in text:
        if "a" <= ch <= "z" or "0" <= ch <= "9":
            keys = [ch]
        elif "A" <= ch <= "Z":
            keys = ["shift", ch.lower()]
        elif ch in CHAR_MAP:
            qcode, need_shift = CHAR_MAP[ch]
            keys = ["shift", qcode] if need_shift else [qcode]
        else:
            raise ValueError(f"Unsupported char: {ch!r}")
        send_combo(sock_path, keys)
        time.sleep(0.03)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sock", default=DEFAULT_SOCK)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status")
    sub.add_parser("kvm")
    key_p = sub.add_parser("key")
    key_p.add_argument("qcode", default="spc", nargs="?")
    combo_p = sub.add_parser("combo")
    combo_p.add_argument("qcodes", nargs="+")
    type_p = sub.add_parser("type")
    type_p.add_argument("text")
    shot_p = sub.add_parser("screen")
    shot_p.add_argument("--out", default="/tmp/vm_screen.ppm")
    shot_p.add_argument("--no-ocr", action="store_true")
    sub.add_parser("powerdown")
    sub.add_parser("quit")
    args = parser.parse_args()

    try:
        if args.action == "status":
            print(json.dumps(qmp_call(args.sock, [{"execute": "query-status"}])[0], indent=2))
        elif args.action == "kvm":
            print(json.dumps(qmp_call(args.sock, [{"execute": "query-kvm"}])[0], indent=2))
        elif args.action == "key":
            print(json.dumps(send_combo(args.sock, [args.qcode])))
        elif args.action == "combo":
            print(json.dumps(send_combo(args.sock, args.qcodes)))
        elif args.action == "type":
            type_text(args.sock, args.text)
            print(json.dumps({"typed": len(args.text)}))
        elif args.action == "screen":
            res = qmp_call(args.sock, [{"execute": "screendump", "arguments": {"filename": args.out}}])
            if "error" in res[0]:
                print(json.dumps(res[0]), file=sys.stderr)
                sys.exit(1)
            print(f"Saved screendump: {args.out} ({os.path.getsize(args.out)} bytes)")
            if not args.no_ocr:
                ocr = subprocess.run(["tesseract", args.out, "stdout", "--psm", "6"], capture_output=True, text=True)
                print("--- OCR ---")
                print(ocr.stdout.strip())
        elif args.action == "powerdown":
            print(json.dumps(qmp_call(args.sock, [{"execute": "system_powerdown"}])[0]))
        elif args.action == "quit":
            print(json.dumps(qmp_call(args.sock, [{"execute": "quit"}])[0]))
    except (OSError, RuntimeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
