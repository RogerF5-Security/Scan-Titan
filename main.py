from __future__ import annotations

import os
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent
ENGINE_DIR = PROJECT_ROOT / "src" / "scan_titan"
REPORTS_DIR = PROJECT_ROOT / "audit_reports"
CONFIG_FILE = PROJECT_ROOT / "config" / "config.yaml"
TARGETS_FILE = PROJECT_ROOT / "targets" / "targets.txt"


def configure_environment() -> None:
    os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(PROJECT_ROOT))
    os.environ.setdefault("SCAN_TITAN_ENGINE_DIR", str(ENGINE_DIR))
    os.environ.setdefault("SCAN_TITAN_CONFIG_FILE", str(CONFIG_FILE))
    os.environ.setdefault("SCAN_TITAN_TARGETS_FILE", str(TARGETS_FILE))
    os.environ.setdefault("SCAN_TITAN_TARGETS_DIR", str(PROJECT_ROOT / "targets"))
    os.environ.setdefault("SCAN_TITAN_WORDLISTS_DIR", str(PROJECT_ROOT / "wordlists"))
    os.environ.setdefault("SCAN_TITAN_REPORTS_DIR", str(REPORTS_DIR))
    os.environ.setdefault("SCAN_TITAN_HISTORY_DIR", str(REPORTS_DIR / "history"))
    os.environ.setdefault("SCAN_TITAN_STATE_FILE", str(REPORTS_DIR / "scan_titan_state.json"))
    os.environ.setdefault("SCAN_TITAN_RUNTIME_FILE", str(REPORTS_DIR / "scan_titan_runtime.json"))
    os.environ.setdefault("SCAN_TITAN_RECON_FILE", str(REPORTS_DIR / "Recon_Matrix.xlsx"))
    os.environ.setdefault("SCAN_TITAN_KNOWLEDGE_FILE", str(PROJECT_ROOT / "data" / "scan_titan_knowledge.json"))
    os.environ.setdefault("SCAN_TITAN_DASHBOARD_FILE", str(REPORTS_DIR / "Daily_vulns_report.html"))


def engine_path_ready() -> None:
    if not (ENGINE_DIR / "Main.py").exists():
        raise RuntimeError(f"Scan Titan engine not found: {ENGINE_DIR}")
    engine_dir = str(ENGINE_DIR)
    if engine_dir in sys.path:
        sys.path.remove(engine_dir)
    sys.path.insert(0, engine_dir)


def run_monitor(argv: list[str]) -> int:
    from ScanTitan_Monitor import main as monitor_main

    sys.argv = ["ScanTitan_Monitor.py", *argv]
    return int(monitor_main())


def run_dashboard() -> int:
    from Dashboard import main as dashboard_main

    return int(dashboard_main())


def run_cleanup_command(argv: list[str]) -> int:
    """python main.py --cleanup [--dry-run]: same retention the scan applies at start."""
    import yaml
    from retention import run_cleanup

    config = yaml.safe_load(CONFIG_FILE.read_text(encoding="utf-8")) or {}
    local = CONFIG_FILE.with_name("config.local.yaml")
    if local.is_file():
        config.update(yaml.safe_load(local.read_text(encoding="utf-8")) or {})
    reports = Path(os.environ["SCAN_TITAN_REPORTS_DIR"])
    external = (config.get("reporting") or {}).get("external_reports_dir") or "audit_reports/external reports"
    external_dir = Path(external) if Path(external).is_absolute() else PROJECT_ROOT / external
    summary = run_cleanup(reports, external_dir, Path(os.environ["SCAN_TITAN_STATE_FILE"]),
                          config.get("retention") or {}, dry_run="--dry-run" in argv)
    if summary.get("external_skipped"):
        print(f"[!] external_reports_dir apunta fuera de este proyecto ({summary['external_skipped']}): "
              "no se limpia. Revise config/config.local.yaml.")
    verb = "se eliminarian" if summary["dry_run"] else "eliminados"
    print(f"[+] Limpieza: {summary['files']} archivo(s) {verb} ({summary['bytes'] / 1_048_576:.1f} MB)"
          + (f"; {summary.get('log_lines_trimmed', 0)} linea(s) de log recortadas" if not summary["dry_run"] else "")
          + "; historial del Daily intacto")
    return 0


def run_health_check() -> int:
    health_check = PROJECT_ROOT / "tools" / "health_check.py"
    import runpy
    namespace = runpy.run_path(str(health_check), run_name="__scan_titan_health_check__")
    return int(namespace["main"]())


def main(argv: list[str] | None = None) -> int:
    configure_environment()
    engine_path_ready()
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "--monitor":
        return run_monitor(args[1:])
    if args and args[0] == "--dashboard":
        return run_dashboard()
    if args and args[0] == "--daily-live":
        run_dashboard()
        from daily_server import serve_daily
        return serve_daily(Path(os.environ["SCAN_TITAN_DASHBOARD_FILE"]))
    if args and args[0] == "--health-check":
        return run_health_check()
    if args and args[0] == "--cleanup":
        return run_cleanup_command(args[1:])
    if args and args[0] == "--retest":
        from retest import main as retest_main

        code = retest_main(args[1:], Path(os.environ["SCAN_TITAN_STATE_FILE"]), Path(os.environ["SCAN_TITAN_REPORTS_DIR"]))
        if code == 0 and "--dry-run" not in args:
            run_dashboard()
        return code

    from Main import main as engine_main

    os.chdir(PROJECT_ROOT)
    return int(engine_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
