#!/usr/bin/env python3
"""Build and verify the Topic 7 lab on a fresh Ubuntu VM.

Every member runs this once on VM-A, then pastes the printed version table into
the Software sheet of the tracker (workbook tasks 2 and 3).

    sudo python3 scripts/setup_lab.py              # install, then verify
    python3 scripts/setup_lab.py --check           # verify only, no root needed
    sudo python3 scripts/setup_lab.py --no-ryu     # skip the legacy Ryu fallback

What it installs
    mininet, openvswitch-switch, hping3, iperf, iperf3, tcpdump, tshark,
    python3-yaml, python3-pandas, python3-matplotlib, python3-pytest, git
    plus a controller runtime:
      Ubuntu 24.04+  os-ken from apt. Ryu is unmaintained and will not build on
                     Python 3.12 or newer. os-ken 4.x is a library only and
                     ships no manager binary, so scripts/osken_manager.py is
                     the launcher. controller/dos_guard.py imports either library.
      Ubuntu 22.04-  Ryu 4.34 in /opt/ryu-env with the pinned eventlet, which is
                     the combination named in the high-level design document.

What it verifies
    the tools are on PATH, Open vSwitch is running and speaks OpenFlow 1.3, the
    controller library imports, the OVS kernel datapath is usable (and tells you
    to pass --datapath user if it is not), the tc scheduler modules needed for
    the 10 Mbit/s links are present, and both topology files load.

Nothing here touches any network outside the VM.
"""
import argparse
import os
import platform
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

APT_PACKAGES = [
    "mininet", "openvswitch-switch", "openvswitch-common",
    "hping3", "iperf", "iperf3", "tcpdump", "tshark",
    "python3-yaml", "python3-pandas", "python3-matplotlib", "python3-pytest",
    "git", "curl", "net-tools",
]

GREEN, RED, YELLOW, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[0m"
if not sys.stdout.isatty():
    GREEN = RED = YELLOW = RESET = ""

results = []       # (ok_or_None, label, detail) -- None means "warning"


def record(ok, label, detail=""):
    results.append((ok, label, detail))
    mark = f"{GREEN}ok  {RESET}" if ok else (f"{RED}FAIL{RESET}" if ok is False else f"{YELLOW}warn{RESET}")
    print(f"  [{mark}] {label}{': ' + detail if detail else ''}")
    return ok


def sh(cmd, check=True, quiet=False):
    """Run a command, return (returncode, output)."""
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True)
    except (FileNotFoundError, PermissionError) as e:
        # a half-installed VM should get a verdict, not a traceback
        return 127, str(e)
    out = (p.stdout + p.stderr).strip()
    if check and p.returncode != 0 and not quiet:
        print(f"    ! {cmd}\n      {out.splitlines()[-1] if out else 'no output'}")
    return p.returncode, out


def need_root():
    if os.geteuid() != 0:
        sys.exit("This step needs root. Re-run with sudo, or use --check to verify only.")


def release():
    info = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    info[k] = v.strip('"')
    except FileNotFoundError:
        sys.exit("Not a Linux distribution with /etc/os-release. This lab is Ubuntu only.")
    if info.get("ID") not in ("ubuntu", "debian"):
        print(f"{YELLOW}warn{RESET}: tested on Ubuntu; found {info.get('PRETTY_NAME')}")
    major = int(info.get("VERSION_ID", "0").split(".")[0] or 0)
    return info.get("PRETTY_NAME", "unknown"), major


# --------------------------------------------------------------------------- install

def install(major, want_ryu):
    need_root()
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    print("\nInstalling packages (this takes a few minutes on a fresh VM)")
    subprocess.run(["apt-get", "update", "-y"], env=env, check=True)
    subprocess.run(["apt-get", "install", "-y"] + APT_PACKAGES, env=env, check=True)

    print("\nController runtime")
    if major >= 24:
        rc, _ = sh(["apt-get", "install", "-y", "python3-os-ken"], check=False)
        if rc != 0:
            print("  python3-os-ken not in this archive, falling back to pip")
            sh([sys.executable, "-m", "pip", "install", "--break-system-packages", "os-ken"])
        print(f"  os-ken installed. Ryu is skipped: it does not build on "
              f"Python {platform.python_version()}.")
    else:
        sh(["apt-get", "install", "-y", "python3-venv", "python3-dev", "build-essential"])
        if want_ryu:
            print("  building Ryu 4.34 in /opt/ryu-env with the pinned eventlet")
            sh(["python3", "-m", "venv", "/opt/ryu-env"])
            sh("/opt/ryu-env/bin/pip install -q 'setuptools<58' wheel 'eventlet==0.30.2' "
               "ryu==4.34 pyyaml pytest")
            sh(["ln", "-sf", "/opt/ryu-env/bin/ryu-manager", "/usr/local/bin/ryu-manager"])
        else:
            sh(["apt-get", "install", "-y", "python3-os-ken"], check=False)

    print("\nServices and kernel modules")
    sh(["systemctl", "enable", "--now", "openvswitch-switch"])
    # tc qdiscs enforce the 10 Mbit/s links; on minimal and cloud images the
    # scheduler modules are in a separate package and links stay unshaped.
    rc, _ = sh(["apt-get", "install", "-y", f"linux-modules-extra-{platform.release()}"], check=False)
    if rc != 0:
        print(f"  {YELLOW}warn{RESET}: linux-modules-extra-{platform.release()} unavailable; "
              "the link checks below will tell you whether tc still works")


# --------------------------------------------------------------------------- verify

def verify():
    print("\nVerifying the lab")

    for tool, flag in (("mn", "--version"), ("ovs-vsctl", "--version"),
                       ("ovs-ofctl", "--version"), ("hping3", "--version"),
                       ("iperf", "--version"), ("tcpdump", "--version")):
        path = shutil.which(tool)
        if not path:
            record(False, tool, "not on PATH")
            continue
        _, out = sh([tool, flag], check=False)
        record(True, tool, out.splitlines()[0][:70] if out else path)

    # os-ken 4.x is a library only: it ships no osken-manager binary and no
    # os_ken.cmd module, so scripts/osken_manager.py is the launcher.
    mgr = shutil.which("osken-manager") or shutil.which("ryu-manager")
    launcher = os.path.join(ROOT, "scripts", "osken_manager.py")
    if mgr:
        record(True, "controller manager", mgr)
    elif os.path.exists(launcher):
        rc, out = sh([sys.executable, launcher, "--help"], check=False, quiet=True)
        record(rc == 0, "controller manager",
               "scripts/osken_manager.py (os-ken has no manager binary)" if rc == 0
               else f"launcher present but failed: {out.splitlines()[-1][:60] if out else ''}")
    else:
        record(False, "controller manager",
               "no manager binary and scripts/osken_manager.py is missing")

    lib = None
    for name in ("os_ken", "ryu"):
        rc, out = sh([sys.executable, "-c",
                      f"import {name}, importlib.metadata as m; "
                      f"print(m.version('{name.replace('_', '-')}'))"], check=False, quiet=True)
        if rc == 0:
            lib = f"{name} {out.strip()}"
            break
    record(bool(lib), "controller library imports", lib or
           "neither os_ken nor ryu importable by this interpreter")

    rc, _ = sh(["systemctl", "is-active", "--quiet", "openvswitch-switch"], check=False, quiet=True)
    record(rc == 0, "openvswitch-switch running",
           "" if rc == 0 else "start it with: sudo systemctl start openvswitch-switch")

    # OpenFlow 1.3 support, which the design requires. ovs-ofctl reports a
    # range as "OpenFlow versions 0x1:0x6", meaning OF1.0 through OF1.5;
    # OF1.3 is wire version 0x4, so the test is whether 4 falls in the range.
    _, out = sh(["ovs-ofctl", "--version"], check=False, quiet=True)
    m = re.search(r"OpenFlow versions\s+0x([0-9a-f]+):0x([0-9a-f]+)", out, re.I)
    if m:
        lo, hi = int(m.group(1), 16), int(m.group(2), 16)
        record(lo <= 0x4 <= hi, "OVS speaks OpenFlow 1.3",
               f"supports wire versions 0x{lo:x}-0x{hi:x} (OF1.3 = 0x4)")
    else:
        record(None, "OVS speaks OpenFlow 1.3",
               f"could not parse version output: {out.splitlines()[-1][:50] if out else 'empty'}")

    # kernel datapath: if absent, Mininet needs --datapath user
    rc, _ = sh(["modprobe", "openvswitch"], check=False, quiet=True)
    if rc == 0 or os.path.exists("/sys/module/openvswitch"):
        record(True, "OVS kernel datapath")
    else:
        record(None, "OVS kernel datapath",
               "absent -- run the demo with the 'user' datapath argument")

    # tc schedulers for the 10 Mbit/s links
    rc, out = sh(["tc", "qdisc", "add", "dev", "lo", "root", "handle", "9999:", "htb"],
                 check=False, quiet=True)
    if rc == 0:
        sh(["tc", "qdisc", "del", "dev", "lo", "root"], check=False, quiet=True)
        record(True, "tc htb available (10 Mbit/s links)")
    elif os.geteuid() != 0:
        record(None, "tc htb available", "not checked, needs root")
    else:
        record(None, "tc htb available",
               "missing -- links will not be shaped; install linux-modules-extra")

    # topology files
    sys.path.insert(0, os.path.join(ROOT, "topology"))
    try:
        from build_topology import load, hosts_by_role
        for name in ("topic7.yaml", "topic7_b.yaml"):
            cfg = load(os.path.join(ROOT, "topology", name))
            record(True, f"topology {name}",
                   f"profile {cfg['profile']}, {len(cfg['hosts'])} hosts, "
                   f"{len(hosts_by_role(cfg, 'attacker'))} attackers")
    except Exception as e:                                  # noqa: BLE001
        record(False, "topology files", str(e))

    rc, out = sh([sys.executable, "-m", "pytest", "-q", os.path.join(ROOT, "tests")],
                 check=False, quiet=True)
    record(rc == 0, "unit tests", out.splitlines()[-1][:70] if out else "")


def version_table():
    """The table to paste into the Software sheet of the tracker."""
    rows = [("Ubuntu", release()[0]), ("Python", platform.python_version()),
            ("Kernel", platform.release())]
    for label, cmd in (("Mininet", ["mn", "--version"]),
                       ("Open vSwitch", ["ovs-vsctl", "--version"]),
                       ("hping3", ["hping3", "--version"]),
                       ("iperf", ["iperf", "--version"]),
                       ("tcpdump", ["tcpdump", "--version"])):
        if shutil.which(cmd[0]):
            _, out = sh(cmd, check=False, quiet=True)
            rows.append((label, out.splitlines()[0].strip()[:60] if out else "installed"))
        else:
            rows.append((label, "NOT INSTALLED"))
    for name in ("os_ken", "ryu"):
        rc, out = sh([sys.executable, "-c",
                      f"import importlib.metadata as m; print(m.version('{name.replace('_','-')}'))"],
                     check=False, quiet=True)
        if rc == 0:
            rows.append(("Controller", f"{name.replace('_','-')} {out.strip()}"))
            break
    else:
        rows.append(("Controller", "NOT INSTALLED"))

    width = max(len(r[0]) for r in rows)
    lines = [f"{k.ljust(width)}  {v}" for k, v in rows]
    body = "\n".join(lines)
    print("\nVersions for the Software sheet of the tracker\n" + "-" * (width + 40))
    print(body)
    out_path = os.path.join(ROOT, "results", "lab_versions.txt")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        f.write(body + "\n")
    print(f"\nAlso written to {out_path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="verify only, do not install")
    ap.add_argument("--no-ryu", action="store_true",
                    help="on Ubuntu 22.04 and older, skip building the legacy Ryu venv")
    a = ap.parse_args()

    pretty, major = release()
    print(f"Topic 7 lab setup\n  {pretty}\n  Python {platform.python_version()}\n  repo {ROOT}")
    if major >= 24:
        print(f"  controller runtime: os-ken (Ryu does not support Python "
              f"{platform.python_version()})")

    if not a.check:
        install(major, want_ryu=not a.no_ryu)
    verify()
    version_table()

    failed = [label for ok, label, _ in results if ok is False]
    warned = [label for ok, label, _ in results if ok is None]
    print()
    if failed:
        print(f"{RED}{len(failed)} check(s) failed:{RESET} " + ", ".join(failed))
        print("See the Troubleshooting table in docs/SETUP_GUIDE.md.")
        return 1
    if warned:
        print(f"{YELLOW}Lab usable with {len(warned)} warning(s):{RESET} " + ", ".join(warned))
    else:
        print(f"{GREEN}Lab ready.{RESET}")
    print("Next: sudo ./scripts/run_demo.sh baseline     then  single, dual, triple, mixed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
