#!/usr/bin/env python3
"""Launcher for the controller app on os-ken.

Ryu shipped a `ryu-manager` command. os-ken 4.x is packaged for OpenStack
Neutron as a library only: it has no `osken-manager` binary, no `os_ken.cmd`
module and no console_scripts entry point, so there is nothing on PATH to start
an application with. This script is the missing launcher. It does what
`ryu-manager` did: register the command line options that os-ken's own modules
define, register the `app` / `--app-lists` options that only the manager
provided, set up logging, then hand the app list to os_ken.base.app_manager.

    python3 scripts/osken_manager.py --ofp-tcp-listen-port 6653 controller/dos_guard.py
    python3 scripts/osken_manager.py --verbose controller/dos_guard.py

On Ubuntu 22.04 and older, where Ryu still installs, `ryu-manager` works and
run_demo.sh prefers it. This script is what makes the lab run on Ubuntu 24.04
and newer, where Ryu cannot be installed at all.
"""
import sys

from os_ken import cfg, log

CONF = cfg.CONF


def main(args=None):
    log.early_init_log()

    # Importing these registers their command line options as a side effect:
    #   os_ken.flags             general flags
    #   os_ken.base.app_manager  pulls in os_ken.controller.controller, which
    #                            registers --ofp-tcp-listen-port and friends
    # app_manager must come first: importing controller.controller directly is
    # a circular import, because app_manager imports Datapath back out of it.
    import os_ken.flags                              # noqa: F401
    from os_ken.base.app_manager import AppManager

    # These two were registered by ryu-manager itself, not by the library, so
    # they have to be registered here or the app name is rejected as unknown.
    CONF.register_cli_opts([
        cfg.ListOpt("app-lists", default=[],
                    help="application module names to run, comma separated"),
        cfg.MultiStrOpt("app", positional=True, default=[],
                        help="application module name to run"),
    ])

    CONF(sys.argv[1:] if args is None else args, project="os-ken")
    log.init_log()

    app_lists = list(CONF.app_lists) + list(CONF.app)
    if not app_lists:
        sys.exit("No application given.\n"
                 "usage: python3 scripts/osken_manager.py "
                 "[--ofp-tcp-listen-port PORT] APP [APP ...]")

    AppManager.run_apps(app_lists)


if __name__ == "__main__":
    main()
