"""
Phase 0 - Environment Verification Script
Prints the installed versions of all required libraries.
"""

import sys
import io

# Reconfigure stdout to UTF-8 so Unicode chars work on Windows consoles
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

print("=" * 55)
print("  Agentic AI IDS - Environment Verification")
print("=" * 55)
print(f"Python : {sys.version}")
print()

# Map of import name -> display name
libs = {
    "pandas": "pandas",
    "numpy": "numpy",
    "sklearn": "scikit-learn",
    "xgboost": "xgboost",
    "lightgbm": "lightgbm",
    "shap": "shap",
    "matplotlib": "matplotlib",
    "seaborn": "seaborn",
    "notebook": "jupyter/notebook",
}

all_ok = True
for import_name, display_name in libs.items():
    try:
        mod = __import__(import_name)
        version = getattr(mod, "__version__", "installed (no __version__)")
        print(f"  [OK] {display_name:<20} {version}")
    except ImportError as e:
        print(f"  [MISSING] {display_name:<14} {e}")
        all_ok = False

print()
if all_ok:
    print("All dependencies are present. Environment is ready.")
else:
    print("One or more dependencies are missing - check install logs.")
print("=" * 55)
