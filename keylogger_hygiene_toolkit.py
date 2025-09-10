#!/usr/bin/env python3
"""
Keylogger Hygiene Toolkit (Read-Only)
- Cross-platform process & network inventory via psutil
- Windows-specific autorun inventory: Registry Run keys + Startup folders + Scheduled Tasks
NOTE: Run in a terminal with appropriate privileges to maximize visibility.
"""

import json
import os
import platform
import subprocess
import sys
from datetime import datetime

import psutil

REPORT_NAME = f"hygiene_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

def list_processes():
    procs = []
    for p in psutil.process_iter(attrs=["pid", "name", "exe", "cmdline", "username", "create_time"]):
        try:
            info = p.info
            conns = []
            # keep it light: only count ESTABLISHED connections
            for c in p.connections(kind="inet"):
                if c.raddr and c.status == psutil.CONN_ESTABLISHED:
                    conns.append({"laddr": str(c.laddr), "raddr": str(c.raddr), "status": c.status})
            info["established_conns"] = conns
            procs.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return procs

def windows_autoruns():
    items = {"registry_run": [], "startup_folders": [], "scheduled_tasks": []}
    try:
        import winreg
        RUN_KEYS = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ]
        for hive, path in RUN_KEYS:
            try:
                with winreg.OpenKey(hive, path) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, i)
                            items["registry_run"].append({"hive": "HKCU" if hive==winreg.HKEY_CURRENT_USER else "HKLM",
                                                          "path": path, "name": name, "value": val})
                            i += 1
                        except OSError:
                            break
            except OSError:
                pass
    except ImportError:
        pass

    # Startup folders
    startup_dirs = [
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
    ]
    for d in startup_dirs:
        if os.path.isdir(d):
            for entry in os.listdir(d):
                items["startup_folders"].append({"dir": d, "item": entry})

    # Scheduled tasks (summary)
    try:
        result = subprocess.run(
            ["schtasks.exe", "/Query", "/FO", "LIST", "/V"],
            capture_output=True, text=True, timeout=20
        )
        if result.returncode == 0:
            items["scheduled_tasks"].append({"raw": result.stdout})
        else:
            items["scheduled_tasks"].append({"error": result.stderr})
    except Exception as e:
        items["scheduled_tasks"].append({"error": str(e)})

    return items

def mac_login_items():
    # Simple snapshot of LaunchAgents/LaunchDaemons
    dirs = [
        os.path.expanduser("~/Library/LaunchAgents"),
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/System/Library/LaunchAgents",
        "/System/Library/LaunchDaemons",
    ]
    items = []
    for d in dirs:
        if os.path.isdir(d):
            for f in os.listdir(d):
                items.append({"dir": d, "item": f})
    return items

def linux_autostart():
    dirs = [
        os.path.expanduser("~/.config/autostart"),
        "/etc/xdg/autostart",
        "/etc/init.d",
        "/etc/systemd/system",
        "/lib/systemd/system",
    ]
    items = []
    for d in dirs:
        if os.path.isdir(d):
            for f in os.listdir(d):
                items.append({"dir": d, "item": f})
    return items

def main():
    os_type = platform.system()
    report = {
        "generated_at": datetime.now().isoformat(),
        "os": os_type,
        "processes": list_processes(),
        "network_summary": psutil.net_if_addrs().__repr__(),  # quick context
    }

    if os_type == "Windows":
        report["autoruns"] = windows_autoruns()
    elif os_type == "Darwin":
        report["login_items"] = mac_login_items()
    else:
        report["autostart"] = linux_autostart()

    with open(REPORT_NAME, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"[OK] Wrote report: {REPORT_NAME}")
    print("Review tips:")
    print("- Unexpected programs in autoruns/autostart?")
    print("- Unknown processes with established outbound connections?")
    print("- Unusual executable paths (temp folders, user profile, random names)?")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCancelled.")
