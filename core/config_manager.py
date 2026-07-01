import json
import os
from dotenv import load_dotenv

# Load local .env file if present
load_dotenv()

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config.json")

DEFAULT_CONFIG = {
    "vt_api_key": "",
    "openrouter_api_key": "",
    "ai_summarizer_url": "",
    "threat_intel_provider": "VirusTotal (Mock)",
    "auto_check_iocs": True
}

def load_config():
    if not os.path.exists(CONFIG_FILE):
        save_config(DEFAULT_CONFIG)
        return DEFAULT_CONFIG
    
    try:
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return DEFAULT_CONFIG

def save_config(config_data):
    with open(CONFIG_FILE, "w") as f:
        json.dump(config_data, f, indent=4)

def get_setting(key, default=None):
    # Check env vars first (e.g. VT_API_KEY, OPENROUTER_API_KEY, or prefixed SIEM_VT_API_KEY)
    env_variants = [key.upper(), f"SIEM_{key.upper()}"]
    for variant in env_variants:
        if variant in os.environ:
            val = os.environ[variant].strip()
            # Handle string booleans if needed
            if val.lower() == "true":
                return True
            if val.lower() == "false":
                return False
            return val
            
    config = load_config()
    return config.get(key, default)

