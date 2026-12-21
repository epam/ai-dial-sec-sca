"""The JSON Schemas of the engine's contract files, shipped inside the package (``sca/schema/<name>.schema.json``)."""
import json
from importlib.resources import files


def load(name: str) -> dict:
    return json.loads((files("sca") / "schema" / f"{name}.schema.json").read_text("utf-8"))
