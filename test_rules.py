import hashlib
import sys
from pathlib import Path
import yara

HERE = Path(__file__).resolve().parent
RULES = HERE.parent / "rules.yar"
FIXTURES = HERE / "fixtures"

PACKER_RULE = "PE_Triage_Packer_And_Obfuscation_Markers"
CASES = [
    ("normal.exe", False),
    ("upx_packed.exe", True),
    ("mpress.exe", True),
    ("themida.exe", True),
    ("vmp.exe", True),
    ("enigma.exe", True),
    ("deep_upx_fp.exe", False),  
]
def main():
    print("rules.yar sha256:", hashlib.sha256(RULES.read_bytes()).hexdigest())
    rules = yara.compile(filepath=str(RULES))
    failed = 0
    for name, expected in CASES:
        path = FIXTURES / name
        if not path.exists():
            print(f"FAIL  {name}: fixture missing run tests/make_fixtures.py first")
            failed += 1
            continue
        matches = rules.match(str(path))
        got = any(m.rule == PACKER_RULE for m in matches)
        ok = got == expected
        if not ok:
            failed += 1
        print(f"{'PASS' if ok else 'FAIL'}  {name}: packer={got}  expected={expected}")
    print()
    if failed:
        print(f"{failed} case(s) failing")
        return 1
    print(f"all {len(CASES)} cases pass")
    return 0

if __name__ == "__main__":
    sys.exit(main())
