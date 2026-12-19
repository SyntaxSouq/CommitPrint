"""Generate SVG → PNG → GIF assets from synthetic example.org commit metadata.

Run: uv run --extra dev python scripts/make_assets.py
"""

import io
import sys
from pathlib import Path

import cairosvg
from PIL import Image
from rich.console import Console

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import commitprint.cli as cli  # noqa: E402
from commitprint.audit import Commit, analyze  # noqa: E402
from commitprint.cli import show  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LOGO = """<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">
<rect width="512" height="512" rx="110" fill="#14162a"/>
<g stroke="#a78bfa" stroke-width="18" fill="none" stroke-linecap="round">
<path d="M116 280v-30a140 140 0 01280 0v70"/>
<path d="M156 324v-74a100 100 0 01200 0v104"/>
<path d="M196 354V250a60 60 0 01120 0v118"/>
<path d="M236 384V250a20 20 0 0140 0v144"/>
</g><circle cx="396" cy="124" r="38" fill="#22d3ee"/>
<path d="M378 124l12 12 22-24" stroke="#14162a" stroke-width="8" fill="none"/>
</svg>"""


def main():
    assets = ROOT / "assets"
    assets.mkdir(exist_ok=True)
    (assets / "logo.svg").write_text(LOGO)
    cairosvg.svg2png(bytestring=LOGO.encode(), write_to=str(assets / "logo.png"), output_width=256)
    console = Console(record=True, width=104, file=io.StringIO(), force_terminal=True)
    cli.console = console
    commits = [
        Commit(
            "a" * 40,
            "Demo",
            "demo@example.org",
            "Demo",
            "demo@example.org",
            1767600000,
            "+0200",
            1767600000,
            "+0200",
        )
    ]
    frames = []
    console.print("$ commitprint scan ./demo --fail-on high", markup=False)
    for step in range(2):
        if step:
            show(analyze(commits))
            console.print("Exit 1: exposed email. Try: commitprint fix --handle Demo", markup=False)
        svg = console.export_svg(title="CommitPrint · synthetic data", clear=False)
        svg = svg.replace("Fira Code", "DejaVu Sans Mono")
        png = cairosvg.svg2png(bytestring=svg.encode(), output_width=1400)
        frames.append(Image.open(io.BytesIO(png)).convert("RGB"))
    height = max(f.height for f in frames)
    padded = []
    for frame in frames:
        canvas = Image.new("RGB", (1400, height), "#292929")
        canvas.paste(frame)
        padded.append(canvas.quantize(colors=96))
    padded[0].save(
        assets / "demo.gif", save_all=True, append_images=padded[1:], duration=[1000, 6000], loop=0
    )


if __name__ == "__main__":
    main()
