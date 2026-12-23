"""Build backend for the old install path: builds the project in the parent directory.

The package moved from framework/ to the repository root. A frontend pointed at this
folder gets the same wheel as one pointed at the root. If this folder was copied away
from its checkout (pip before 21.3 builds from a copy), there is no parent project to
build, and the install stops with the command to use instead.
"""
import os

from setuptools import build_meta as _setuptools

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MOVED = "Jadart installs from the repository root now: pip install '.[disasm]'"


def _forward(hook, *directories, **kwargs):
    if not (os.path.isfile(os.path.join(_ROOT, "pyproject.toml"))
            and os.path.isfile(os.path.join(_ROOT, "jadart", "__init__.py"))):
        raise SystemExit(_MOVED)
    # A frontend may pass its output directory relative to this folder.
    directories = [os.path.abspath(d) for d in directories]
    os.chdir(_ROOT)
    return getattr(_setuptools, hook)(*directories, **kwargs)


def get_requires_for_build_wheel(config_settings=None):
    return _forward("get_requires_for_build_wheel", config_settings=config_settings)


def get_requires_for_build_sdist(config_settings=None):
    return _forward("get_requires_for_build_sdist", config_settings=config_settings)


def get_requires_for_build_editable(config_settings=None):
    return _forward("get_requires_for_build_editable", config_settings=config_settings)


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    return _forward("prepare_metadata_for_build_wheel", metadata_directory,
                    config_settings=config_settings)


def prepare_metadata_for_build_editable(metadata_directory, config_settings=None):
    return _forward("prepare_metadata_for_build_editable", metadata_directory,
                    config_settings=config_settings)


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return _forward("build_wheel", wheel_directory, config_settings=config_settings,
                    metadata_directory=metadata_directory)


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    return _forward("build_editable", wheel_directory, config_settings=config_settings,
                    metadata_directory=metadata_directory)


def build_sdist(sdist_directory, config_settings=None):
    return _forward("build_sdist", sdist_directory, config_settings=config_settings)
