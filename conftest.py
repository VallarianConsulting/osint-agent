# Put the package on the path for tests without installing it.
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
