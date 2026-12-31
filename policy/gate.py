"""Security gate: read scan reports, fail build on HIGH/CRITICAL.

Usage: python policy/gate.py report1.json [report2.json ...]
Supports Trivy JSON and generic {"findings":[{"severity":"HIGH"}]}.
Exit 0 = pass, 1 = blocked. Threshold via GATE_FAIL_ON env (default HIGH,CRITICAL).
"""
import json, os, sys

FAIL_ON = {s.strip().upper() for s in os.getenv("GATE_FAIL_ON", "HIGH,CRITICAL").split(",")}

def severities(data):
    out = []
    # Trivy format
    for result in data.get("Results", []) or []:
        for v in result.get("Vulnerabilities", []) or []:
            out.append(str(v.get("Severity", "")).upper())
        for m in result.get("Misconfigurations", []) or []:
            out.append(str(m.get("Severity", "")).upper())
        for s in result.get("Secrets", []) or []:
            out.append(str(s.get("Severity", "CRITICAL")).upper())
    # Generic format
    for f in data.get("findings", []) or []:
        out.append(str(f.get("severity", "")).upper())
    return out

def main(paths):
    blocked = []
    for path in paths:
        with open(path) as fh:
            data = json.load(fh)
        for sev in severities(data):
            if sev in FAIL_ON:
                blocked.append(f"{path}: {sev}")
    if blocked:
        print(f"GATE BLOCKED: {len(blocked)} finding(s) at {sorted(FAIL_ON)}")
        for b in blocked[:20]:
            print(" -", b)
        return 1
    print("GATE PASSED: no findings at", sorted(FAIL_ON))
    return 0

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(2)
    sys.exit(main(sys.argv[1:]))
