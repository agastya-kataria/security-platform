"""Load the three standalone components without relying on the current directory."""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(ROOT / "1-siem-elk" / "detection-rules"))
sys.path.insert(0, str(ROOT / "2-phishing-ml"))
sys.path.insert(0, str(ROOT / "3-phishguard"))
