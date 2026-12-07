#!/usr/bin/env python3
import sys
from os_ken import cfg, log

CONF = cfg.CONF

def main(args=None):
    log.early_init_log()

    import os_ken.flags                              
    from os_ken.base.app_manager import AppManager
    try:                                             
        import os_ken.app.wsgi                      
    except ImportError:
        pass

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
