from pathlib import Path


def module_dirs():
    return [str(Path(__file__).parent / "modules")]


def states_dirs():
    return [str(Path(__file__).parent / "states")]
