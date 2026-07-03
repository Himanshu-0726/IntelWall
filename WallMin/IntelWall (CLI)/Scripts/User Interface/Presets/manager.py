import os
import json
from datetime import datetime

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
PRESETS_FILE = os.path.join(DATA_DIR, "presets.json")


def _ensure_data_dir():
    os.makedirs(DATA_DIR, exist_ok=True)


def _load_presets():
    _ensure_data_dir()
    if os.path.exists(PRESETS_FILE):
        try:
            with open(PRESETS_FILE, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, ValueError):
            backup_path = PRESETS_FILE + ".bak"
            try:
                os.replace(PRESETS_FILE, backup_path)
            except OSError:
                pass
            return {}
    return {}


def _save_presets(presets):
    _ensure_data_dir()
    try:
        with open(PRESETS_FILE, "w") as f:
            json.dump(presets, f, indent=4)
    except OSError:
        return False
    return True


def save_preset(name, backend_name, snapshot, chains_data=None):
    presets = _load_presets()
    presets[name] = {
        "name": name,
        "backend": backend_name,
        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "snapshot": snapshot,
        "chains": chains_data or {},
    }
    _save_presets(presets)
    return True


def load_preset(name):
    presets = _load_presets()
    return presets.get(name)


def list_presets():
    presets = _load_presets()
    result = []
    for name, data in presets.items():
        result.append({
            "name": name,
            "backend": data.get("backend", "unknown"),
            "created": data.get("created", "unknown"),
        })
    return result


def delete_preset(name):
    presets = _load_presets()
    if name in presets:
        del presets[name]
        _save_presets(presets)
        return True
    return False


def apply_preset(name, backend):
    preset = load_preset(name)
    if not preset:
        return False, f"Preset '{name}' not found."

    snapshot = preset.get("snapshot", "")
    if not snapshot:
        return False, f"Preset '{name}' has no snapshot data."

    success, output = backend.restore(snapshot)
    if success:
        return True, f"Preset '{name}' applied successfully."
    return False, f"Failed to apply preset '{name}': {output}"


def create_preset_from_template(template_name, backend_name, backend, template_rules):
    snapshot = backend.backup()
    success = save_preset(
        name=f"{template_name}-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        backend_name=backend_name,
        snapshot=snapshot,
    )
    return success, snapshot
