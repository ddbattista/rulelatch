"""Mark wheels containing a native executable as platform-specific."""

from pathlib import Path
import os
from setuptools import setup, Distribution
from setuptools.command.bdist_wheel import bdist_wheel

BINARY = (
    Path(__file__).parent
    / "src"
    / "rulelatch"
    / "_bin"
    / ("rulelatch-checker.exe" if os.name == "nt" else "rulelatch-checker")
)
BUNDLED = BINARY.is_file()


class BinaryDistribution(Distribution):
    def has_ext_modules(self):
        return BUNDLED


class PlatformWheel(bdist_wheel):
    def get_tag(self):
        python, abi, platform = super().get_tag()
        if BUNDLED:
            return "py3", "none", platform
        return python, abi, platform


setup(distclass=BinaryDistribution, cmdclass={"bdist_wheel": PlatformWheel})
