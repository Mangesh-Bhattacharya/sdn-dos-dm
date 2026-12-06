"""dashboard: optional live web GUI for dos_guard (a second Ryu application, read only).

Run in the same ryu-manager as dos_guard.py, which starts Ryu's built-in web server:

    sudo ryu-manager --ofp-tcp-listen-port 6653 --wsapi-host 127.0.0.1 \
        controller/dos_guard.py controller/dashboard.py
    # open http://127.0.0.1:8080/

or:  sudo GUI=1 ./scripts/run_demo.sh <scenario>

Routes (GET only):
    /            the page (controller/web/dashboard.html, no external libraries)
    /api/state   DosGuard.snapshot() plus the run's ground truth (attackers.json)

Read only by design: this app calls DosGuard.snapshot() and reads two files from the
run directory. It never sends an OpenFlow message, so it cannot change detection or
mitigation. tests/test_dashboard.py enforces this.
"""
import json
import os

try:
    from ryu.app.wsgi import ControllerBase, WSGIApplication, route
    from ryu.base import app_manager
    from webob import Response
except ImportError:  # development fallback only (os-ken)
    from os_ken.app.wsgi import ControllerBase, WSGIApplication, route
    from os_ken.base import app_manager
    from webob import Response

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "web", "dashboard.html")
GUARD_APP = "DosGuard"          # the RyuApp name of controller/dos_guard.py
_Base = getattr(app_manager, "RyuApp", None) or getattr(app_manager, "OSKenApp")


def ground_truth(log_dir, epoch):
    """Planned attackers and attack start of a scripted run, if the run wrote them."""
    out = {"available": False}
    pj = os.path.join(log_dir or "", "attackers.json")
    if not os.path.exists(pj):
        return out
    try:
        with open(pj) as f:
            out = dict(json.load(f), available=True)
        st = os.path.join(log_dir, "attack_start.txt")
        if os.path.exists(st) and epoch:
            with open(st) as f:
                out["attack_t"] = round(float(f.read().strip()) - epoch, 2)
    except (OSError, ValueError):
        out["available"] = False
    return out


def state(guard):
    snap = guard.snapshot()
    snap["ground_truth"] = ground_truth(snap["config"].get("log_dir"), snap.get("epoch"))
    return snap


class Dashboard(_Base):
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        kwargs["wsgi"].register(DashboardController, {"dashboard_app": self})

    def guard(self):
        return app_manager.lookup_service_brick(GUARD_APP)


class DashboardController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super().__init__(req, link, data, **config)
        self.app = data["dashboard_app"]

    @route("dashboard", "/", methods=["GET"])
    def page(self, req, **kwargs):
        with open(PAGE, "rb") as f:
            body = f.read()
        return Response(content_type="text/html", charset="utf-8", body=body,
                        headers={"Cache-Control": "no-store"})

    @route("dashboard", "/api/state", methods=["GET"])
    def api_state(self, req, **kwargs):
        guard = self.app.guard()
        if guard is None:
            body = {"error": "dos_guard is not running in this ryu-manager"}
            return Response(status=503, content_type="application/json", charset="utf-8",
                            body=json.dumps(body).encode())
        return Response(content_type="application/json", charset="utf-8",
                        body=json.dumps(state(guard), default=str).encode(),
                        headers={"Cache-Control": "no-store"})
