"""Renderiza los wallpapers de Scan Titan a PNG con Playwright (Chromium/Edge)."""
from pathlib import Path
from playwright.sync_api import sync_playwright

SRC = Path(__file__).resolve().parent
OUT = SRC.parent
JOBS = [  # (html, ancho CSS, alto CSS, escala, salida)
    ("pc.html", 1920, 1080, 2, "ScanTitan_PC_3840x2160.png"),
    ("mobile.html", 430, 932, 3, "ScanTitan_Movil_1290x2796.png"),
]

with sync_playwright() as p:
    try:
        browser = p.chromium.launch()
    except Exception:
        browser = p.chromium.launch(channel="msedge")
    for html, w, h, s, out in JOBS:
        if not (SRC / html).exists():
            continue
        page = browser.new_page(viewport={"width": w, "height": h}, device_scale_factor=s)
        page.goto((SRC / html).as_uri())
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT / out))
        print("OK", out)
    browser.close()
