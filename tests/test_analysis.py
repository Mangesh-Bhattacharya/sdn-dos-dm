import json, os, subprocess, sys, tempfile
ROOT = os.path.join(os.path.dirname(__file__), "..")


def make_run(d, epoch=1000.0, attack_wall=1040.0, drop_t=43.4):
    open(os.path.join(d, "events.csv"), "w").write(
        "t,event,src,detail\n"
        f"0.0,controller_start,,epoch={epoch}\n"
        f"{drop_t},detected,10.0.0.2,pps=900 thr=50\n"
        f"{drop_t},drop_sent,10.0.0.2,hard_timeout=60\n"
        f"{drop_t + 0.004},drop_confirmed,10.0.0.2,barrier_ms=4.0\n")
    open(os.path.join(d, "samples.csv"), "w").write(
        "t,src,packets,pps,threshold\n10.0,10.0.0.1,50,5,50\n44,10.0.0.2,9999,900,50\n")
    open(os.path.join(d, "attack_start.txt"), "w").write(str(attack_wall))
    open(os.path.join(d, "run_config.yaml"), "w").write("protected: ['10.0.0.1','10.0.0.4']\n")
    open(os.path.join(d, "h1_ping.txt"), "w").write(
        "100 packets transmitted, 99 received, 1% packet loss, time 99ms\n"
        "rtt min/avg/max/mdev = 1.0/2.5/9.0/1.0 ms\n")


def test_detection_time_uses_controller_epoch():
    with tempfile.TemporaryDirectory() as d:
        make_run(d)   # attack at controller t = 40.0, drop at 43.4
        subprocess.run([sys.executable, os.path.join(ROOT, "analysis", "analyze.py"), d],
                       check=True, capture_output=True)
        s = json.load(open(os.path.join(d, "summary.json")))
        assert s["blocked"]["10.0.0.2"]["detection_time_s"] == 3.4
        assert s["blocked"]["10.0.0.2"]["barrier_ms"] == 4.0
        assert s["false_blocks"] == 0
        assert s["client_ping"]["h1"]["loss_pct"] == 1.0


def test_attackers_json_sets_onset_per_source_and_false_blocks():
    with tempfile.TemporaryDirectory() as d:
        make_run(d)
        # h3 starts 5 s after h1; h1 (a client host) is an attacker this run, 10.0.0.6 never was
        open(os.path.join(d, "events.csv"), "a").write(
            "44.0,drop_sent,10.0.0.1,hard_timeout=60\n45.0,drop_sent,10.0.0.6,hard_timeout=60\n")
        json.dump({"scenario": "custom", "target": "10.0.0.4", "seed": None, "stagger_s": 5,
                   "attackers": [{"name": "h1", "ip": "10.0.0.1", "start_offset_s": 0.0},
                                 {"name": "h2", "ip": "10.0.0.2", "start_offset_s": 0.0}]},
                  open(os.path.join(d, "attackers.json"), "w"))
        subprocess.run([sys.executable, os.path.join(ROOT, "analysis", "analyze.py"), d],
                       check=True, capture_output=True)
        s = json.load(open(os.path.join(d, "summary.json")))
        assert s["false_blocks"] == 1                      # only 10.0.0.6
        assert s["blocked"]["10.0.0.1"]["detection_time_s"] == 4.0


def test_baseline_run_counts_any_block_as_false():
    # a baseline run writes attackers.json with no attackers: every drop rule is a false block
    with tempfile.TemporaryDirectory() as d:
        make_run(d)
        json.dump({"scenario": "baseline", "target": "10.0.0.4", "seed": None, "stagger_s": 0,
                   "attackers": []}, open(os.path.join(d, "attackers.json"), "w"))
        subprocess.run([sys.executable, os.path.join(ROOT, "analysis", "analyze.py"), d],
                       check=True, capture_output=True)
        s = json.load(open(os.path.join(d, "summary.json")))
        assert s["false_blocks"] == 1
