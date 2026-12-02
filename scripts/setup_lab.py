#!/usr/bin/env python3
"""Build and verify the Topic 7 lab on a fresh Ubuntu VM.

Every member runs this once on VM-A, then pastes the printed version table into
the Software sheet of the tracker (workbook tasks 2 and 3).

    sudo python3 scripts/setup_lab.py              # install, then verify
    python3 scripts/setup_lab.py --check           # verify only, no root needed
    sudo python3 scripts/setup_lab.py --no-ryu     # development only: os-ken instead of Ryu

What it installs
    mininet, openvswitch-switch, hping3, iperf, iperf3, tcpdump, tshark,
    python3-yaml, python3-pandas, python3-matplotlib, python3-pytest, git
    plus the controller runtime, Ryu 4.34 (the course requires Ryu):
      Ryu is unmaintained and does not build on Python 3.10 or newer, and every
      current Ubuntu ships a newer Python. So on every release (22.04, 24.04,
      26.04) the script installs a private CPython 3.9 with uv into
      /opt/uv-python, builds Ryu 4.34 with the pinned eventlet 0.30.2 and
      setuptools<58 in /opt/ryu-env, and links /usr/local/bin/ryu-manager.
      The system Python is not touched. --no-ryu installs os-ken instead,
      for development only; controller/dos_guard.py imports either library.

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
    if want_ryu:
        install_ryu()
    else:
        rc, _ = sh(["apt-get", "install", "-y", "python3-os-ken"], check=False)
        if rc != 0:
            sh([sys.executable, "-m", "pip", "install", "--break-system-packages", "os-ken"])
        print(f"  {YELLOW}warn{RESET}: os-ken installed instead of Ryu (--no-ryu). "
              "Use this for development only; the graded demo runs on Ryu.")

    print("\nServices and kernel modules")
    sh(["systemctl", "enable", "--now", "openvswitch-switch"])
    # tc qdiscs enforce the 10 Mbit/s links; on minimal and cloud images the
    # scheduler modules are in a separate package and links stay unshaped.
    rc, _ = sh(["apt-get", "install", "-y", f"linux-modules-extra-{platform.release()}"], check=False)
    if rc != 0:
        print(f"  {YELLOW}warn{RESET}: linux-modules-extra-{platform.release()} unavailable; "
              "the link checks below will tell you whether tc still works")


RYU_ENV = "/opt/ryu-env"
RYU_MANAGER = os.path.join(RYU_ENV, "bin", "ryu-manager")


def install_ryu():
    """Ryu 4.34 on a private CPython 3.9, the same on every Ubuntu release."""
    env = dict(os.environ, UV_PYTHON_INSTALL_DIR="/opt/uv-python", VIRTUAL_ENV=RYU_ENV)
    if not shutil.which("uv"):
        rc, _ = sh([sys.executable, "-m", "pip", "install", "--break-system-packages", "uv"],
                   check=False, quiet=True)
        if rc != 0:                       # pip older than 23 has no --break-system-packages
            sh([sys.executable, "-m", "pip", "install", "uv"])
    uv = shutil.which("uv") or "/usr/local/bin/uv"
    print("  installing CPython 3.9 (uv) and building Ryu 4.34 in /opt/ryu-env")
    steps = [
        [uv, "python", "install", "3.9"],
        [uv, "venv", "--clear", "-p", "3.9", RYU_ENV],
        # Ryu's setup.py needs pbr and an old setuptools; build without isolation
        # so it uses these pinned versions instead of a fresh, too-new setuptools.
        [uv, "pip", "install", "setuptools<58", "wheel", "pbr"],
        [uv, "pip", "install", "--no-build-isolation",
         "ryu==4.34", "eventlet==0.30.2", "pyyaml"],
    ]
    for cmd in steps:
        p = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if p.returncode != 0:
            print(f"    ! {' '.join(cmd)}\n      {(p.stdout + p.stderr).strip()[-300:]}")
            sys.exit("Ryu install failed. See the Troubleshooting table in docs/SETUP_GUIDE.md.")
    sh(["ln", "-sf", RYU_MANAGER, "/usr/local/bin/ryu-manager"])
    _, out = sh([RYU_MANAGER, "--version"], check=False, quiet=True)
    print(f"  {out.strip() or 'ryu-manager installed'}")


def ryu_version():
    py = os.path.join(RYU_ENV, "bin", "python")
    if not os.path.exists(py):
        return None
    rc, out = sh([py, "-c", "import importlib.metadata as m; print(m.version('ryu'))"],
                 check=False, quiet=True)
    return out.strip() if rc == 0 else None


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

    # The course requires Ryu: ryu-manager from /opt/ryu-env (see install_ryu).
    mgr = shutil.which("ryu-manager") or (RYU_MANAGER if os.path.exists(RYU_MANAGER) else None)
    if mgr:
        rc, out = sh([mgr, "--version"], check=False, quiet=True)
        record(rc == 0, "Ryu controller (ryu-manager)",
               out.strip() if rc == 0 else f"present but fails: {out[-60:]}")
    else:
        record(False, "Ryu controller (ryu-manager)",
               "not installed -- run: sudo python3 scripts/setup_lab.py")
    rv = ryu_version()
    record(bool(rv), "Ryu library imports", f"ryu {rv} in {RYU_ENV}" if rv else
           f"ryu not importable from {RYU_ENV}")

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
    rv = ryu_version()
    rows.append(("Controller", f"Ryu {rv} (Python 3.9, {RYU_ENV})" if rv else "Ryu NOT INSTALLED"))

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
                    help="install os-ken instead of Ryu (development only, not for the demo)")
    a = ap.parse_args()

    pretty, major = release()
    print(f"Topic 7 lab setup\n  {pretty}\n  Python {platform.python_version()}\n  repo {ROOT}")
    print("  controller runtime: Ryu 4.34 on a private Python 3.9 (/opt/ryu-env)")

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
