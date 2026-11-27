import argparse

from ws_cli import __version__


def main():
    parser = argparse.ArgumentParser(
        prog="ws",
        description="Workspace and process context manager."
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"ws {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("dashboard", help="Open workspace dashboard")
    subparsers.add_parser("diagnose", help="Diagnose WS installation")

    args = parser.parse_args()

    if args.command == "dashboard":
        print("WS Dashboard is under development.")

    elif args.command == "diagnose":
        print("WS installation is working.")

    else:
        parser.print_help()
