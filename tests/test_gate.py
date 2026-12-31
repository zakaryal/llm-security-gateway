import json, subprocess, sys
def run(path):
    return subprocess.run([sys.executable, "policy/gate.py", path], capture_output=True, text=True)
def test_good_passes():
    assert run("policy/sample-good.json").returncode == 0
def test_bad_blocked():
    r = run("policy/sample-bad.json"); assert r.returncode == 1 and "BLOCKED" in r.stdout
def test_generic_format(tmp_path):
    p = tmp_path / "r.json"; p.write_text(json.dumps({"findings": [{"severity": "HIGH"}]}))
    assert run(str(p)).returncode == 1
