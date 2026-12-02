#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""Run PowerShell commands inside the Windows 11 VM over WinRM (127.0.0.1:5985)."""

import argparse
import sys
import time
import winrm


def make_session(endpoint, user, password, timeout=20):
    return winrm.Session(
        endpoint,
        auth=(user, password),
        transport="basic",
        read_timeout_sec=timeout,
        operation_timeout_sec=max(5, timeout - 5),
    )


def wait_for_winrm(endpoint, user, password, wait_seconds):
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        try:
            res = make_session(endpoint, user, password, timeout=6).run_ps("Write-Output WINRM_OK")
            if res.status_code == 0 and b"WINRM_OK" in res.std_out:
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", default="http://127.0.0.1:5985/wsman")
    parser.add_argument("--user", default="admin")
    parser.add_argument("--password", default="KvmTest123!")
    parser.add_argument("--wait", type=int, default=0, help="Wait up to N seconds for WinRM to respond")
    parser.add_argument("command", nargs="?", help="PowerShell command or script to execute")
    args = parser.parse_args()

    if args.wait > 0:
        if not wait_for_winrm(args.endpoint, args.user, args.password, args.wait):
            print(f"Error: Timed out after {args.wait}s waiting for WinRM.", file=sys.stderr)
            sys.exit(1)
        if not args.command:
            sys.exit(0)
    elif not args.command:
        parser.error("command is required unless --wait is specified")

    res = make_session(args.endpoint, args.user, args.password).run_ps(args.command)
    if res.std_out:
        sys.stdout.write(res.std_out.decode("utf-8", errors="replace"))
    if res.std_err:
        sys.stderr.write(res.std_err.decode("utf-8", errors="replace"))
    sys.exit(res.status_code)


if __name__ == "__main__":
    main()
