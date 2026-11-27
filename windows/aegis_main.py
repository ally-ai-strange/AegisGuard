"""AegisGuard Antivirus entry point.

  AegisGuard.exe                    open the app
  AegisGuard.exe --minimized        start in background (used by "Start with Windows")
  AegisGuard.exe scan <path> [...]  command-line scan (exit code 1 if threats found)
  AegisGuard.exe scan --quarantine <path>   scan and quarantine threats
  AegisGuard.exe update             update definitions (all feeds, ClamAV, Web Shield lists)
  AegisGuard.exe url <link>         check a link
"""
import sys


def cli(argv):
    from aegis import paths, quarantine, updater
    from aegis.engine import Definitions, Scanner, quick_scan_targets

    settings = paths.load_settings()
    cmd = argv[0]
    if cmd == "update":
        defs = Definitions().load()
        n = updater.update(settings["update_urls"], settings=settings, defs=defs)
        print(f"{n} source(s) updated. Signatures: {defs.count:,}")
        return 0
    if cmd == "url" and len(argv) > 1:
        from aegis import webshield
        v, reasons = webshield.analyze_url(argv[1])
        print(f"{argv[1]}: {v or 'no known threat'}")
        for r in reasons:
            print("  -", r)
        return 1 if v else 0
    if cmd == "scan":
        args = argv[1:]
        do_q = "--quarantine" in args
        targets = [a for a in args if not a.startswith("--")] or quick_scan_targets()
        defs = Definitions().load()
        print(f"AegisGuard CLI - {defs.count:,} signatures (v{defs.version})")
        found = []

        def on_detect(d):
            found.append(d)
            print(f"[{d.verdict.upper()}] {d.threat}  ({d.method}, score {d.score})  {d.path}")
            for r in d.details:
                print("     -", r)
            if do_q:
                try:
                    quarantine.quarantine(d.path, d.threat, d.sha256); print("     -> quarantined")
                except Exception as e:
                    print("     -> quarantine failed:", e)

        stats = Scanner(defs, settings).scan_paths(targets, on_detect=on_detect)
        print(f"\nScanned {stats.files} files, {stats.threats} threats, {stats.skipped} skipped.")
        return 1 if found else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    args = sys.argv[1:]
    if args and args[0] in ("scan", "update", "url", "help", "--help"):
        sys.exit(cli(args))
    if args and args[0] == "--uninstall-cleanup":
        from aegis import selfprotect, webshield, paths
        selfprotect.mark_clean_exit()                     # stops the watchdog from reviving the app
        import subprocess, os as _os
        subprocess.run(["taskkill", "/F", "/IM", "AegisGuard.exe", "/FI", f"PID ne {_os.getpid()}"], capture_output=True)
        try:
            webshield.remove_hosts()
            if paths.load_settings().get("protected_dns"):
                webshield.set_protected_dns(None)
        except Exception:
            pass
        from aegis import ransomware
        shield = ransomware.RansomwareShield(paths.load_settings(), lambda i: None)
        shield.plant_canaries(); shield.remove_canaries()
        selfprotect.remove_elevated_autostart()
        sys.exit(0)
    if args and args[0] == "--watchdog":
        from aegis.selfprotect import watchdog_main
        watchdog_main(int(args[1]))
        sys.exit(0)
    from aegis.gui import main
    main(minimized="--minimized" in args, revived="--revived" in args)
