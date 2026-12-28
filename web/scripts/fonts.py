"""Cuts the interface's fonts: python scripts/fonts.py <InterVariable.woff2> <directory of @fontsource-variable/geist-mono>

Inter comes from the npm package inter-ui: the copies made for Google Fonts lack cv05 and ss03, the letter forms that
keep l, 1 and I apart. Needs fonttools and brotli.
"""
import pathlib
import shutil
import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

OUT = pathlib.Path(__file__).parent.parent / "src" / "fonts"
# As Google Fonts cuts them; src/app/fonts.ts names the second range for the browser.
RANGES = {
    "latin": "0-FF,131,152-153,2BB-2BC,2C6,2DA,2DC,304,308,329,2000-206F,20AC,2122,2190-2193,2212,2215,FEFF,FFFD",
    "latin-ext": "100-2BA,2BD-2C5,2C7-2CC,2CE-2D7,2DD-2FF,304,308,329,1D00-1DBF,1E00-1E9F,1EF2-1EFF,2020,20A0-20AB,20AD-20C0,2113,2C60-2C7F,A720-A7FF",
}

inter, geist = map(pathlib.Path, sys.argv[1:])
for name, unicodes in RANGES.items():
    font = TTFont(inter)
    options = subset.Options(flavor="woff2", hinting=False, layout_features=["calt", "ccmp", "cv05", "kern", "locl", "mark", "mkmk", "ss03", "tnum"])
    cutter = subset.Subsetter(options)
    cutter.populate(unicodes=subset.parse_unicodes(unicodes))
    cutter.subset(font)
    font = instancer.instantiateVariableFont(font, {"opsz": 14, "wght": (400, 600)})
    subset.save_font(font, OUT / f"inter-{name}.woff2", options)
    shutil.copy(geist / "files" / f"geist-mono-{name}-wght-normal.woff2", OUT / f"geist-mono-{name}.woff2")
