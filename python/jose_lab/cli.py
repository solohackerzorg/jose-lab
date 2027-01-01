import json
import sys

from . import analyze_jwt


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] in ("-h", "--help"):
        print("Usage: jose-lab <token|->  (- reads the token from stdin)",
              file=sys.stderr)
        return 2 if len(argv) != 1 else 0
    token = sys.stdin.read() if argv[0] == "-" else argv[0]
    result = analyze_jwt(token)
    print(json.dumps(result, indent=2))
    serious = any(f["level"] in ("critical", "high") for f in result["findings"])
    return 1 if result.get("error") or serious else 0


if __name__ == "__main__":
    sys.exit(main())
