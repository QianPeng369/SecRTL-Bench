from pathlib import Path
from typing import Any
import yaml

ROOT = Path(__file__).resolve().parents[2]


def load_config(path: Path | None = None) -> dict[str, Any]:
    try:
        config = yaml.safe_load((path or ROOT / 'configs/full_corpus.yaml').read_text())
    except yaml.YAMLError:
        raise ValueError('Invalid configuration YAML') from None
    if not isinstance(config, dict):
        raise ValueError('Configuration must be an object')
    if not isinstance(config.get('llm', {}), dict):
        raise ValueError('LLM configuration must be an object')
    return config
