#!/usr/bin/env python3
"""
ShieldBoot — Python Antivirus Scanner Engine
Handles: drive detection, ClamAV scanning, quarantine, reporting
Works on: Windows, Linux, macOS
"""

import os
import sys
import shutil
import subprocess
import platform
import threading
import datetime
import hashlib
import json
from pathlib import Path


# ── Platform Detection ────────────────────────────────────────
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX   = platform.system() == "Linux"
IS_MAC     = platform.system() == "Darwin"


# ── Paths ─────────────────────────────────────────────────────
class Paths:
    BASE        = Path(os.path.dirname(os.path.abspath(__file__)))
    TEMP        = Path(os.environ.get("TEMP", "/tmp")) / "ShieldBoot"
    LOGS        = BASE / "ShieldBoot_Logs"
    QUARANTINE  = BASE / "ShieldBoot_Quarantine"
    CLAMDB      = BASE / "ClamAV_DB"
    TIMESTAMP   = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    LOG_FILE    = LOGS / f"scan_{TIMESTAMP}.log"
    REPORT_FILE = LOGS / f"report_{TIMESTAMP}.txt"

    @classmethod
    def ensure_dirs(cls):
        for d in [cls.LOGS, cls.QUARANTINE, cls.CLAMDB, cls.TEMP]:
            d.mkdir(parents=True, exist_ok=True)


# ── Drive Detection ───────────────────────────────────────────
class DriveDetector:

    @staticmethod
    def get_drives() -> list[dict]:
        """Returns list of drives with name, size, type, path."""
        drives = []

        if IS_WINDOWS:
            try:
                import wmi
                c = wmi.WMI()
                for disk in c.Win32_DiskDrive():
                    size_gb = round(int(disk.Size or 0) / 1e9, 1)
                    dtype = "USB" if "Removable" in (disk.MediaType or "") else "HDD/SSD"
                    drives.append({
                        "index": disk.Index,
                        "name":  disk.Model or f"Disk {disk.Index}",
                        "size":  f"{size_gb} GB",
                        "type":  dtype,
                        "path":  f"\\\\.\\PHYSICALDRIVE{disk.Index}",
                        "removable": dtype == "USB"
                    })
            except ImportError:
                # Fallback without wmi
                import string
                for letter in string.ascii_uppercase:
                    path = f"{letter}:\\"
                    if os.path.exists(path):
                        try:
                            total = shutil.disk_usage(path).total
                            drives.append({
                                "index": len(drives),
                                "name":  f"Drive {letter}:",
                                "size":  f"{round(total/1e9,1)} GB",
                                "type":  "Drive",
                                "path":  path,
                                "removable": total < 64e9
                            })
                        except:
                            pass

        elif IS_LINUX:
            try:
                result = subprocess.run(
                    ["lsblk", "-J", "-o", "NAME,SIZE,TYPE,MOUNTPOINT,MODEL,RM"],
                    capture_output=True, text=True, timeout=10
                )
                data = json.loads(result.stdout)
                for dev in data.get("blockdevices", []):
                    if dev.get("type") == "disk":
                        drives.append({
                            "index": len(drives),
                            "name":  dev.get("model") or dev["name"],
                            "size":  dev.get("size", "?"),
                            "type":  "USB" if dev.get("rm") else "HDD/SSD",
                            "path":  f"/dev/{dev['name']}",
                            "removable": bool(dev.get("rm"))
                        })
            except:
                for d in Path("/dev").glob("sd?"):
                    drives.append({
                        "index": len(drives),
                        "name":  d.name,
                        "size":  "?",
                        "type":  "Drive",
                        "path":  str(d),
                        "removable": False
                    })

        elif IS_MAC:
            try:
                result = subprocess.run(
                    ["diskutil", "list", "-plist"],
                    capture_output=True, text=True, timeout=10
                )
                import plistlib
                data = plistlib.loads(result.stdout.encode())
                for disk in data.get("AllDisksAndPartitions", []):
                    drives.append({
                        "index": len(drives),
                        "name":  disk.get("DeviceIdentifier", ""),
                        "size":  "?",
                        "type":  "Disk",
                        "path":  f"/dev/{disk.get('DeviceIdentifier','')}",
                        "removable": False
                    })
            except:
                pass

        return drives

    @staticmethod
    def get_usb_letter() -> str | None:
        """Find the USB drive letter (Windows) or mount point (Linux)."""
        if IS_WINDOWS:
            try:
                import wmi
                c = wmi.WMI()
                for disk in c.Win32_LogicalDisk():
                    if disk.DriveType == 2:  # Removable
                        return disk.DeviceID
            except:
                import string
                for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
                    p = f"{letter}:\\"
                    if os.path.exists(p) and shutil.disk_usage(p).total < 64e9:
                        return f"{letter}:"
        elif IS_LINUX:
            for line in subprocess.run(
                ["lsblk", "-rno", "LABEL,MOUNTPOINT"],
                capture_output=True, text=True
            ).stdout.splitlines():
                parts = line.split()
                if len(parts) == 2 and "SHIELDBOOT" in parts[0].upper():
                    return parts[1]
        return None


# ── ClamAV Wrapper ─────────────────────────────────────────────
class ClamScanner:

    def __init__(self, scan_path: str, log_file: Path, quarantine_dir: Path,
                 on_progress=None, on_threat=None, on_log=None):
        self.scan_path     = scan_path
        self.log_file      = log_file
        self.quarantine    = quarantine_dir
        self.on_progress   = on_progress  # callback(pct, current_file)
        self.on_threat     = on_threat    # callback(type, name, path)
        self.on_log        = on_log       # callback(message, level)
        self.threats       = 0
        self.suspects      = 0
        self.scanned       = 0
        self.total_files   = 0
        self._stop         = False

    def _log(self, msg, level="info"):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        with open(self.log_file, "a", encoding="utf-8", errors="ignore") as f:
            f.write(line + "\n")
        if self.on_log:
            self.on_log(msg, level)

    def stop(self):
        self._stop = True

    def _count_files(self) -> int:
        try:
            result = subprocess.run(
                ["find", self.scan_path, "-type", "f"] if not IS_WINDOWS
                else ["cmd", "/c", f"dir /s /b /a-d \"{self.scan_path}\""],
                capture_output=True, text=True, timeout=30
            )
            return len(result.stdout.strip().splitlines())
        except:
            return 0

    def find_clamscan(self) -> str | None:
        """Locate clamscan binary."""
        for name in ["clamscan", "clamscan.exe"]:
            path = shutil.which(name)
            if path:
                return path
        # Windows common paths
        for p in [
            r"C:\Program Files\ClamAV\clamscan.exe",
            r"C:\ClamAV\clamscan.exe",
            str(Paths.BASE / "ClamAV" / "clamscan.exe"),
        ]:
            if os.path.exists(p):
                return p
        return None

    def update_definitions(self) -> bool:
        """Run freshclam to update virus definitions."""
        freshclam = shutil.which("freshclam") or shutil.which("freshclam.exe")
        if not freshclam:
            for p in [r"C:\Program Files\ClamAV\freshclam.exe", r"C:\ClamAV\freshclam.exe"]:
                if os.path.exists(p):
                    freshclam = p
                    break
        if freshclam:
            self._log("Updating virus definitions...", "info")
            try:
                subprocess.run([freshclam], timeout=120, capture_output=True)
                self._log("Virus definitions updated.", "ok")
                return True
            except:
                self._log("Definition update failed (offline mode).", "warn")
        return False

    def run(self) -> dict:
        """Run the full scan. Returns results dict."""
        self._log("=== ShieldBoot Scan Started ===", "ok")
        self._log(f"Target: {self.scan_path}", "info")
        self._log(f"Platform: {platform.system()} {platform.release()}", "info")

        clamscan = self.find_clamscan()
        if not clamscan:
            self._log("ClamAV not found! Please install ClamAV.", "error")
            return self._result()

        ver = subprocess.run([clamscan, "--version"], capture_output=True, text=True)
        self._log(f"Engine: {ver.stdout.strip()}", "info")

        # Count files
        self._log("Counting files...", "info")
        self.total_files = self._count_files()
        self._log(f"Files to scan: {self.total_files:,}", "info")

        # Build scan command
        cmd = [
            clamscan,
            "--recursive",
            f"--log={self.log_file}",
            "--suppress-ok-results",
            f"--move={self.quarantine}",
            "--bell",
        ]

        # Exclude virtual dirs
        for excl in ["/proc", "/sys", "/dev", "/run"]:
            cmd += [f"--exclude-dir={excl}"]

        # Custom DB path if available
        if (Paths.CLAMDB / "main.cvd").exists() or (Paths.CLAMDB / "main.cld").exists():
            cmd.append(f"--database={Paths.CLAMDB}")

        cmd.append(self.scan_path)

        # Run and parse output in real time
        start = datetime.datetime.now()
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, errors="ignore", bufsize=1
            )

            for line in proc.stdout:
                if self._stop:
                    proc.terminate()
                    self._log("Scan stopped by user.", "warn")
                    break

                line = line.strip()
                if not line:
                    continue

                # Threat found
                if "FOUND" in line:
                    self.threats += 1
                    parts = line.split(":")
                    path = parts[0].strip() if parts else line
                    name = parts[-1].replace("FOUND", "").strip() if len(parts) > 1 else "Unknown"
                    self._log(f"THREAT: {name} → {path}", "error")
                    if self.on_threat:
                        self.on_threat("threat", name, path)

                # Heuristic / suspicious
                elif any(x in line for x in ["Heuristics", "PUA.", "Suspect"]):
                    self.suspects += 1
                    self._log(f"SUSPICIOUS: {line}", "warn")
                    if self.on_threat:
                        self.on_threat("warn", line, "")

                # File being scanned
                elif line.startswith(("/", "C:\\", "D:\\")):
                    self.scanned += 1
                    pct = min(99, int(self.scanned * 100 / max(self.total_files, 1)))
                    short = line[:60] + "..." if len(line) > 60 else line
                    if self.on_progress:
                        self.on_progress(pct, short)

            proc.wait()

        except FileNotFoundError:
            self._log("clamscan binary not found.", "error")
        except Exception as e:
            self._log(f"Scan error: {e}", "error")

        elapsed = (datetime.datetime.now() - start).seconds
        result = self._result(elapsed)
        self._write_report(result)
        return result

    def _result(self, elapsed=0) -> dict:
        return {
            "threats":   self.threats,
            "suspects":  self.suspects,
            "scanned":   self.scanned,
            "quarantine":len(list(self.quarantine.glob("*"))) if self.quarantine.exists() else 0,
            "elapsed":   elapsed,
            "log":       str(self.log_file),
            "report":    str(Paths.REPORT_FILE),
            "scan_path": self.scan_path,
        }

    def _write_report(self, r: dict):
        report = f"""
{'='*54}
         SHIELDBOOT ANTIVIRUS SCAN REPORT
{'='*54}
 Date       : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
 Platform   : {platform.system()} {platform.release()}
 Target     : {r['scan_path']}
 Duration   : {r['elapsed']}s
{'-'*54}
 Files Scanned   : {r['scanned']:,}
 Threats Found   : {r['threats']}
 Suspicious      : {r['suspects']}
 Quarantined     : {r['quarantine']}
{'-'*54}
 VERDICT: {'✔ SYSTEM CLEAN' if r['threats'] == 0 else '⚠ THREATS DETECTED — ACTION REQUIRED'}
{'='*54}
 Quarantine Dir  : {Paths.QUARANTINE}
 Full Log        : {r['log']}
{'='*54}
"""
        with open(Paths.REPORT_FILE, "w", encoding="utf-8") as f:
            f.write(report)
        self._log(f"Report saved: {Paths.REPORT_FILE}", "ok")


# ── Downloader ────────────────────────────────────────────────
class Downloader:
    RUFUS_URL  = "https://github.com/pbatard/rufus/releases/download/v4.4/rufus-4.4.exe"
    ALPINE_URL = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/alpine-standard-x86_64-latest.iso"

    @staticmethod
    def download(url: str, dest: Path, on_progress=None) -> bool:
        import urllib.request
        try:
            def reporthook(count, block_size, total_size):
                if total_size > 0 and on_progress:
                    pct = int(count * block_size * 100 / total_size)
                    on_progress(min(pct, 100))

            urllib.request.urlretrieve(url, str(dest), reporthook)
            return dest.exists()
        except Exception as e:
            return False


# ── USB Setup ─────────────────────────────────────────────────
class UsbSetup:

    @staticmethod
    def copy_shieldboot_files(usb_path: str, on_log=None) -> bool:
        base = Path(usb_path)
        dirs = ["shieldboot", "ShieldBoot_Logs", "ShieldBoot_Quarantine", "ClamAV_DB"]
        for d in dirs:
            (base / d).mkdir(parents=True, exist_ok=True)
            if on_log: on_log(f"Created: {d}/", "ok")

        # Copy scripts
        scripts = ["shieldboot.sh", "autorun.sh", "README.md"]
        for s in scripts:
            src = Paths.BASE / s
            if src.exists():
                shutil.copy2(src, base / "shieldboot" / s)
                if on_log: on_log(f"Copied: {s}", "ok")
            else:
                if on_log: on_log(f"Not found: {s} (add manually)", "warn")

        # Copy ClamAV DB if local
        for ext in ["*.cvd", "*.cld"]:
            for f in Paths.CLAMDB.glob(ext):
                shutil.copy2(f, base / "ClamAV_DB" / f.name)
                if on_log: on_log(f"Copied DB: {f.name}", "ok")

        # Write README
        readme = base / "README.txt"
        readme.write_text("""
======================================================
  ShieldBoot — Bootable USB Antivirus Scanner
======================================================
HOW TO USE:
 1. Insert USB into ANY infected PC
 2. Restart PC and press F12 / F9 / Esc / Del
 3. Select USB from boot menu
 4. ShieldBoot auto-scans the PC!

Results → ShieldBoot_Logs/
Threats → ShieldBoot_Quarantine/
======================================================
""")
        if on_log: on_log("README.txt written to USB root.", "ok")
        return True


# ── Standalone CLI (no GUI) ───────────────────────────────────
def cli_main():
    print("\n" + "="*54)
    print("   SHIELDBOOT — Python Antivirus Scanner")
    print("="*54)

    Paths.ensure_dirs()

    if len(sys.argv) > 1:
        scan_path = sys.argv[1]
    else:
        print("\nAvailable drives:")
        drives = DriveDetector.get_drives()
        for d in drives:
            print(f"  [{d['index']}] {d['name']} — {d['size']} ({d['type']})")
        idx = input("\nSelect drive index to scan (or enter a path): ").strip()
        try:
            scan_path = drives[int(idx)]["path"]
        except:
            scan_path = idx

    print(f"\nTarget: {scan_path}")
    print("Starting scan...\n")

    def on_progress(pct, f):
        print(f"\r  [{pct:3d}%] {f[:55]:<55}", end="", flush=True)

    def on_threat(ttype, name, path):
        tag = "[THREAT]" if ttype == "threat" else "[SUSPECT]"
        print(f"\n  {tag} {name}")
        print(f"         {path}")

    def on_log(msg, level):
        colors = {"ok":"✔", "error":"✗", "warn":"!", "info":"·"}
        print(f"  {colors.get(level,'·')} {msg}")

    scanner = ClamScanner(
        scan_path, Paths.LOG_FILE, Paths.QUARANTINE,
        on_progress=on_progress, on_threat=on_threat, on_log=on_log
    )
    scanner.update_definitions()
    result = scanner.run()

    print("\n\n" + "="*54)
    print(f"  Files Scanned : {result['scanned']:,}")
    print(f"  Threats       : {result['threats']}")
    print(f"  Suspicious    : {result['suspects']}")
    print(f"  Quarantined   : {result['quarantine']}")
    print(f"  Duration      : {result['elapsed']}s")
    print("="*54)
    if result["threats"] == 0:
        print("  ✔ SYSTEM IS CLEAN")
    else:
        print(f"  ⚠ {result['threats']} THREAT(S) FOUND — CHECK QUARANTINE")
    print(f"\n  Report: {result['report']}")
    print("="*54 + "\n")


if __name__ == "__main__":
    cli_main()
