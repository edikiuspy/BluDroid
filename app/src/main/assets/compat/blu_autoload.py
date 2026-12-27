#!/usr/bin/env python3
"""
blu_autoload.py — glue script: PS5 blu-point (DHCPv6) exploit + automatic payload load.

What it does (default, "autoloader" mode)
-----------------------------------------
1. Runs the Gl0ttis/ps5-blu-point chain (``exploit.py --payload relapse``):
   DHCPv6 pre-auth RCE -> ASLR/KASLR bypass -> Relapse kernel exploit ->
   launches ``elfldr`` which then listens on **TCP 9021**.
2. Waits until elfldr accepts connections.
3. Pushes ONE file: ``autoloader.elf`` (itsPLK/ps5-unified-autoloader v0.1.8).
   The autoloader then runs *on the PS5*, exactly like the Y2JB chain:
   - it looks for ``/data/ps5_autoloader/autoload.txt`` (or a USB copy);
   - if there is none, it starts the bundled **Payload Manager** (pldmgr);
   - pldmgr then loads its own sequence from ``/data/pldmgr/autoload.txt``
     (kstuff, ShadowMountPlus, ftpsrv, klogsrv, ...).

   So the host only needs to do the DHCPv6 exploit + one push. All payload
   management stays on the console, as with Y2JB. No YouTube, no manual pldmgr.

With ``--use-config`` instead, step 3 pushes every ELF from a host-side
``autoload.txt`` directly (the old behaviour, for consoles without pldmgr).

Why port 9021 (not 9020)
------------------------
During the exploit, blu-point's ROP chain opens a *temporary* TCP pivot on 9020
to deliver the KASLR leak + Relapse bootstrap. After Relapse runs, ``elfldr``
serves payloads on **9021** (htons(9021) is hardcoded in wobkot-elfldr.elf, and
the official ps5-payload-dev/elfldr README sends payloads to 9021). No conflict.

Payload protocol (per ps5-payload-dev/elfldr)
---------------------------------------------
Connect to PS5:9021, send the raw ELF bytes, half-close (SHUT_WR) so elfldr sees
EOF and loads it. One connection per payload — exactly like ``nc -q0 host 9021 < p.elf``.

Config format (autoload.txt — compatible with itsPLK/ps5-y2jb-autoloader)
-------------------------------------------------------------------------
    # comment lines start with #
    kstuff.elf                 # payload file (path relative to --payload-dir)
    !2000                      # wait 2000 ms before sending the NEXT payload
    shadowmount.elf
    goldhen.elf

Usage
-----
    # host on the same L2 segment as the PS5; PS5 has IPv4 10.77.0.2, FW 13.00:
    sudo python3 blu_autoload.py --iface eth0 --target-ip 10.77.0.2 --firmware 13.00

    # elfldr already running (e.g. you ran exploit.py yourself) — only push autoloader:
    sudo python3 blu_autoload.py --skip-exploit --target-ip 10.77.0.2

    # see what would happen without touching the console:
    python3 blu_autoload.py --dry-run

    CLI flags override environment variables (IFACE, TARGET_IP, FIRMWARE,
    PS5_LL, PS5_MAC, PAYLOAD, RETRY_DELAY, ELFLDR_PORT, AUTOLOADER, CONFIG),
    which override the generic defaults. Invalid configuration exits with
    code 2 instead of retrying forever.

The PS5 needs NO special IPv6 setup: DHCPv6 is link-local, and the TCP pivot /
elfldr push use the PS5's normal IPv4 address. The PS5-side prerequisite for
the default mode is a working pldmgr setup (/data/pldmgr/autoload.txt).
Turn DHCPv6 off on your router so the rogue DHCPv6 server is the only one
answering the PS5's Solicit.
"""

import argparse
import ipaddress
import os
import socket
import subprocess
import sys
import time

# elfldr serves payloads here. 9020 is only the exploit's temporary pivot.
DEFAULT_ELFLDR_PORT = 9021
# Your console firmware. 13.00 is fully supported by blu-point (2.00-13.60 full chain).
DEFAULT_FIRMWARE = "13.00"
DEFAULT_IFACE = "eth0"
DEFAULT_TARGET_IP = "10.77.0.2"
DEFAULT_RETRY_DELAY = 2.0
DEFAULT_PAYLOAD_DELAY = 0.0

EXIT_OK, EXIT_TRANSIENT, EXIT_CONFIG = 0, 1, 2


def env(name, default=None):
    """Read an environment setting; empty values count as unset."""
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def mac_to_link_local(mac):
    """Derive the IPv6 link-local address from a MAC (EUI-64, U/L bit flipped)."""
    if not mac:
        return None
    compact = mac.replace(":", "").replace("-", "").strip()
    if len(compact) != 12:
        return None
    try:
        b = bytes.fromhex(compact)
    except ValueError:
        return None
    b0 = b[0] ^ 0x02
    # Canonical form (RFC 5952) so string comparison with inet_ntop works
    # even when the first hextet has a leading zero (e.g. fe80::2e4:...).
    return str(ipaddress.IPv6Address(
        f"fe80::{b0:02x}{b[1]:02x}:{b[2]:02x}ff:fe{b[3]:02x}:{b[4]:02x}{b[5]:02x}"))


def interface_names():
    try:
        return sorted(name for _, name in socket.if_nameindex())
    except OSError:
        return []


def validate_config(args):
    """Return an error string (configuration error -> exit 2), or None."""
    if not args.skip_exploit:
        try:
            ipaddress.IPv4Address(args.target_ip)
        except ValueError:
            return f"invalid TARGET_IP / --target-ip: {args.target_ip!r}"
        try:
            socket.if_nametoindex(args.iface)
        except OSError:
            names = interface_names()
            hint = f" Available interfaces: {', '.join(names)}" if names else ""
            return f"interface {args.iface!r} does not exist.{hint}"
        full, _ = firmware_versions()
        if full and args.firmware not in full:
            return (f"unknown firmware {args.firmware!r}. Supported full-chain versions: "
                    f"{', '.join(full)}")
        if args.payload not in ("relapse",):
            return f"unknown payload {args.payload!r} (supported: relapse)"
    if args.ps5_mac and not args.ps5_ll:
        derived = mac_to_link_local(args.ps5_mac)
        if not derived:
            return f"invalid PS5_MAC / --ps5-mac: {args.ps5_mac!r} (expected aa:bb:cc:dd:ee:ff)"
        args.ps5_ll = derived
        print(f"[*] PS5 link-local: {derived} (derived from PS5_MAC {args.ps5_mac})")
    if args.retry_delay < 0:
        return "RETRY_DELAY / --retry-delay must be >= 0"
    if args.payload_delay < 0:
        return "PAYLOAD_DELAY / --payload-delay must be >= 0"
    return None


# ──────────────────────────── config parsing ────────────────────────────

def parse_config(path, payload_dir):
    """Parse an autoload.txt-style file.

    Returns an ordered list of steps:
        ('delay', milliseconds)   -> sleep before the next action
        ('file',  absolute_path)  -> push this ELF to elfldr

    ``!NNNN`` sets the delay (ms) applied before the next payload, matching the
    itsPLK autoloader semantics. ``#`` starts a comment; blank lines are ignored.
    """
    if not os.path.isfile(path):
        print(f"[!] config not found: {path}")
        sys.exit(EXIT_CONFIG)

    steps = []
    pending_delay_ms = 0
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("!"):
                try:
                    pending_delay_ms = int(line[1:])
                except ValueError:
                    print(f"[!] line {lineno}: bad delay directive {line!r} (expected !<ms>)")
                continue
            # payload filename (case-sensitive, like itsPLK)
            fpath = line if os.path.isabs(line) else os.path.join(payload_dir, line)
            steps.append(("delay", pending_delay_ms))
            pending_delay_ms = 0
            steps.append(("file", fpath))
    return steps


# ──────────────────────────── firmware list ────────────────────────────

def firmware_versions():
    """Return (full_versions, scenet_only_versions) from ps5-blu-point/offsets.py."""
    here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.join(here, "ps5-blu-point"))
    try:
        from offsets import SCENET, LC_GADGETS, LK_WRAPPERS, KERNEL
        full = sorted(set(KERNEL) & set(LC_GADGETS) & set(LK_WRAPPERS), key=lambda v: [int(p) for p in v.split(".")])
        extra = sorted(set(SCENET) - set(full), key=lambda v: [int(p) for p in v.split(".")])
        return full, extra
    except ImportError as exc:
        print(f"[!] cannot load firmware offsets: {exc}")
        return [], []


# ──────────────────────────── exploit runner ────────────────────────────

def run_exploit(exploit_py, iface, target_ip, firmware, verbose,
                ps5_ll=None, payload="relapse", kaslr_settle_us=0):
    """Run blu-point's exploit.py (Relapse chain) as a subprocess.

    exploit.py sends Router Advertisements and waits for the PS5's DHCPv6
    Solicit (up to ~3 min), runs the full chain, launches elfldr, then exits.
    Needs root (raw sockets). Output is streamed straight to the terminal.
    """
    if not os.path.isfile(exploit_py):
        print(f"[!] exploit.py not found at: {exploit_py} (use --exploit-path)")
        return EXIT_CONFIG
    cmd = [
        sys.executable, exploit_py,
        "--iface", iface,
        "--target-ip", target_ip,
        "--firmware", firmware,
        "--payload", payload,
    ]
    if ps5_ll:
        # Fixed PS5 link-local (MAC-derived). Without it, when the PS5
        # has no ARP entry yet, foreign devices' Solicits are accepted
        # and eat all 15 ASLR attempts.
        cmd += ["--ps5-ll", ps5_ll]
    if kaslr_settle_us:
        cmd += ["--kaslr-settle-us", str(kaslr_settle_us)]
    if verbose:
        cmd.append("-v")
    print(f"[*] Exploit: {' '.join(cmd)}")
    try:
        return subprocess.run(cmd).returncode
    except FileNotFoundError:
        print(f"[!] exploit.py not found at: {exploit_py} (use --exploit-path)")
        return EXIT_CONFIG


# ──────────────────────────── elfldr interaction ────────────────────────────

def wait_for_elfldr(host, port, timeout=30.0, interval=0.5):
    """Poll until something accepts TCP connections on host:port (elfldr)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(interval)
    return False


def push_payload(host, port, path, retries=3, settle=0.25):
    """Send one raw ELF to elfldr over TCP, one connection per payload."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as e:
        print(f"    [-] cannot read {path}: {e}")
        return False

    name = os.path.basename(path)
    last_err = None
    for attempt in range(1, retries + 1):
        try:
            with socket.create_connection((host, port), timeout=5) as s:
                s.sendall(data)
                s.shutdown(socket.SHUT_WR)   # signal EOF -> elfldr loads what it got
                time.sleep(settle)           # let elfldr read/flush before we close
                try:
                    s.settimeout(1.0)
                    s.recv(64)               # drain any status bytes (ignored)
                except OSError:
                    pass
            print(f"    [+] {name} ({len(data)} bytes) sent")
            return True
        except OSError as e:
            last_err = e
            print(f"    [!] {name}: attempt {attempt}/{retries} failed: {e}")
            time.sleep(1.0)
    print(f"    [-] {name}: FAILED ({last_err})")
    return False


# ──────────────────────────── orchestration ────────────────────────────

def do_cycle(args, steps):
    """One full exploit -> wait -> push cycle. Returns True on success."""
    # 1) kernel exploit (unless elfldr is already up)
    if not args.skip_exploit:
        rc = run_exploit(args.exploit_path, args.iface, args.target_ip,
                         args.firmware, args.verbose, args.ps5_ll,
                         payload=args.payload,
                         kaslr_settle_us=args.kaslr_settle_us)
        if rc == EXIT_CONFIG:
            print(f"[-] exploit.py exited with code {rc}: configuration error (not retrying)")
            args._config_error = True
            return False
        if rc != 0:
            print(f"[-] exploit.py exited with code {rc}")
            return False
    else:
        print("[*] --skip-exploit: assuming elfldr is already running")

    # 2) wait for elfldr to accept connections on 9021
    print(f"[*] Waiting for elfldr on {args.target_ip}:{args.elfldr_port} "
          f"(up to {args.wait_timeout:.0f}s) ...")
    if not wait_for_elfldr(args.target_ip, args.elfldr_port, timeout=args.wait_timeout):
        print("[-] elfldr did not come up. Is the exploit finished and the PS5 reachable?")
        return False
    print("[+] elfldr is accepting connections")

    if args.payload_delay:
        print(f"[*] Waiting {args.payload_delay:g}s before payload handoff "
              "(kernel memory settle)")
        time.sleep(args.payload_delay)

    # 3a) autoloader mode (default): push ONE file; the PS5 does the rest
    if not args.use_config:
        if not os.path.isfile(args.autoloader):
            print(f"[-] autoloader not found: {args.autoloader}")
            return False
        print(f"[*] Pushing autoloader -> {args.target_ip}:{args.elfldr_port}")
        print("    (on the PS5: no /data/ps5_autoloader/autoload.txt -> pldmgr -> "
              "/data/pldmgr/autoload.txt)")
        return push_payload(args.target_ip, args.elfldr_port, args.autoloader)

    # 3b) host-side config mode: push payloads in configured order
    ok = True
    for kind, val in steps:
        if kind == "delay":
            if val:
                print(f"    ... waiting {val} ms")
                time.sleep(val / 1000.0)
            continue
        path = val
        if not os.path.isfile(path):
            print(f"    [-] missing payload file: {path}")
            ok = False
            continue
        print(f"[*] Pushing {os.path.basename(path)} -> {args.target_ip}:{args.elfldr_port}")
        if not push_payload(args.target_ip, args.elfldr_port, path):
            ok = False
        if args.inter_payload_delay:
            time.sleep(args.inter_payload_delay)
    return ok


def print_plan(steps, args):
    print(f"Target: {args.target_ip}:{args.elfldr_port}  firmware: {args.firmware}")
    print(f"Interface: {args.iface}")
    print(f"Exploit: {'skip' if args.skip_exploit else args.exploit_path}")
    if not args.use_config:
        print(f"Mode: autoloader -> push {args.autoloader} "
              f"[{'ok' if os.path.isfile(args.autoloader) else 'MISSING'}]")
        print("Then on the PS5: autoloader -> pldmgr -> /data/pldmgr/autoload.txt")
        return
    print(f"Config: {args.config}")
    print(f"Payload dir: {args.payload_dir}")
    print("Plan:")
    for kind, val in steps:
        if kind == "delay":
            if val:
                print(f"  wait {val} ms")
        else:
            exists = os.path.isfile(val)
            mark = "ok" if exists else "MISSING"
            print(f"  push {val}  [{mark}]")


# ──────────────────────────── CLI ────────────────────────────

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(
        description="Run PS5 blu-point Relapse exploit, then push autoloader.elf to elfldr (TCP 9021) so pldmgr starts on the PS5.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("--iface", default=env("IFACE", DEFAULT_IFACE),
                    help="network interface facing the PS5 (L2) [env: IFACE]")
    ap.add_argument("--target-ip", default=env("TARGET_IP", DEFAULT_TARGET_IP),
                    help="PS5 IP reachable over IPv4 (its DHCPv4 address; DHCPv6 is link-local) "
                         "[env: TARGET_IP]")
    ap.add_argument("--firmware", default=env("FIRMWARE", env("PS5_FIRMWARE", DEFAULT_FIRMWARE)),
                    help="PS5 firmware version [env: FIRMWARE / PS5_FIRMWARE]")
    ap.add_argument("--ps5-mac", default=env("PS5_MAC"),
                    help="PS5 MAC address; derives the IPv6 link-local (EUI-64) [env: PS5_MAC]")
    ap.add_argument("--ps5-ll", default=env("PS5_LL"),
                    help="optional PS5 IPv6 link-local (overrides PS5_MAC; filters foreign "
                         "DHCPv6 Solicits; recommended on busy networks) [env: PS5_LL]")
    ap.add_argument("--payload", default=env("PAYLOAD", "relapse"),
                    help="blu-point payload name [env: PAYLOAD]")
    ap.add_argument("--retry-delay", type=float,
                    default=float(env("RETRY_DELAY", DEFAULT_RETRY_DELAY)),
                    help="seconds between whole-cycle retries with --loop [env: RETRY_DELAY]")
    ap.add_argument("--kaslr-settle-us", type=int,
                    default=int(env("KASLR_SETTLE_US", "0")),
                    help="optional settle window (us) before the KASLR route socket "
                         "[env: KASLR_SETTLE_US]")
    ap.add_argument("--payload-delay", type=float,
                    default=float(env("PAYLOAD_DELAY", DEFAULT_PAYLOAD_DELAY)),
                    help="seconds to wait after elfldr comes up before pushing payloads "
                         "[env: PAYLOAD_DELAY]")
    ap.add_argument("--autoloader",
                    default=env("AUTOLOADER", os.path.join(script_dir, "autoloader.elf")),
                    help="itsPLK unified-autoloader .elf pushed after the exploit (default mode) "
                         "[env: AUTOLOADER]")
    ap.add_argument("--use-config", action="store_true",
                    help="push payloads from a host-side --config list instead of autoloader.elf")
    ap.add_argument("--config",
                    default=env("CONFIG", os.path.join(script_dir, "autoload.txt")),
                    help="autoload.txt-style payload list (only with --use-config) [env: CONFIG]")
    ap.add_argument("--payload-dir", default=None,
                    help="directory containing the ELF files (default: directory of --config)")
    ap.add_argument("--exploit-path", default=os.path.join(script_dir, "ps5-blu-point", "exploit.py"),
                    help="path to ps5-blu-point/exploit.py")
    ap.add_argument("--elfldr-port", type=int,
                    default=int(env("ELFLDR_PORT", env("ELFDR_PORT", DEFAULT_ELFLDR_PORT))),
                    help="elfldr payload port (9021; NOT the 9020 exploit pivot) "
                         "[env: ELFLDR_PORT / ELFDR_PORT]")
    ap.add_argument("--skip-exploit", action="store_true",
                    help="don't run exploit.py; only push payloads to an already-running elfldr")
    ap.add_argument("--wait-timeout", type=float, default=30.0,
                    help="max seconds to wait for elfldr to accept connections")
    ap.add_argument("--inter-payload-delay", type=float, default=0.5,
                    help="extra settle time (s) after each payload push")
    ap.add_argument("--retries", type=int, default=0,
                    help="retry the whole cycle N times on failure (useful when PS5 boots late)")
    ap.add_argument("--loop", action="store_true",
                    help="repeat the whole cycle until it succeeds (on-boot daemon mode)")
    ap.add_argument("--dry-run", action="store_true", help="print the plan, touch nothing")
    ap.add_argument("--list-firmware", action="store_true",
                    help="list firmware versions with offsets and exit")
    ap.add_argument("-v", "--verbose", action="store_true", help="verbose exploit output")
    args = ap.parse_args()

    if args.list_firmware:
        full, extra = firmware_versions()
        print(f"Full exploit support ({len(full)} versions, 2.00-13.60):")
        print("  " + ", ".join(full))
        if extra:
            print(f"\nDHCPv6 userland/SCENET offsets only ({len(extra)} version; no kernel/Relapse chain):")
            print("  " + ", ".join(extra))
        return EXIT_OK

    if not args.dry_run:
        error = validate_config(args)
        if error:
            print(f"[!] configuration error: {error}")
            return EXIT_CONFIG
    elif args.ps5_mac and not args.ps5_ll:
        derived = mac_to_link_local(args.ps5_mac)
        if derived:
            args.ps5_ll = derived

    if args.payload_dir is None:
        args.payload_dir = os.path.dirname(os.path.abspath(args.config)) or script_dir

    steps = []
    if args.use_config:
        steps = parse_config(args.config, args.payload_dir)
        if not any(k == "file" for k, _ in steps):
            print("[!] no payload files listed in config")
            return EXIT_CONFIG
    elif not os.path.isfile(args.autoloader):
        print(f"[!] autoloader not found: {args.autoloader} "
              "(download ps5-unified-autoloader release, or use --use-config)")
        return EXIT_CONFIG

    if args.dry_run:
        print_plan(steps, args)
        return EXIT_OK

    attempt = 0
    while True:
        attempt += 1
        args._config_error = False
        print(f"\n=== cycle {attempt} ===")
        if do_cycle(args, steps):
            print("\n*** done: all payloads pushed ***")
            return EXIT_OK
        if getattr(args, "_config_error", False):
            print("\n[-] configuration error: fix the settings and restart")
            return EXIT_CONFIG
        if not (args.loop or attempt <= args.retries):
            print("\n[-] cycle failed")
            return EXIT_TRANSIENT
        print(f"[*] retrying in {args.retry_delay:.0f}s ...")
        time.sleep(args.retry_delay)


if __name__ == "__main__":
    sys.exit(main())