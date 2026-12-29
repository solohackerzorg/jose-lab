import sys,json
from . import analyze_jwt
def main():
    token=sys.argv[1] if len(sys.argv)>1 else sys.stdin.read()
    print(json.dumps(analyze_jwt(token),indent=2))
if __name__=="__main__": main()
