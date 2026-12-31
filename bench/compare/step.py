# Shared deterministic workload for cross-language comparison (CPython 3).
# Usage: python3 step.py single | <iterations>
import sys


def step(x: int) -> int:
    y = (x * 48271 + 1) % 1000003
    return y + 1 if y % 7 == 0 else y


def main() -> None:
    arg = sys.argv[1] if len(sys.argv) > 1 else "single"
    x = 12345
    if arg != "single":
        iterations = int(arg)
        for _ in range(iterations):
            x = step(x)
    else:
        x = step(x)
    print(x)


if __name__ == "__main__":
    main()
