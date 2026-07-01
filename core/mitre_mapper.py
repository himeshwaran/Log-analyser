import pandas as pd

# Mapping of Sysmon Event IDs to MITRE ATT&CK Techniques
# Reference: https://attack.mitre.org/
SYSMON_MITRE_MAP = {
    "1": {
        "technique": "T1059.003 - Windows Command Shell",
        "tactic": "Execution",
        "description": "Process Creation: May indicate execution of malicious commands or scripts."
    },
    "3": {
        "technique": "T1071.001 - Web Protocols",
        "tactic": "Command and Control",
        "description": "Network Connection: Possible C2 communication or data exfiltration."
    },
    "5": {
        "technique": "T1059 - Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Process Terminated: Could be an attempt to stop security software."
    },
    "7": {
        "technique": "T1055 - Process Injection",
        "tactic": "Privilege Escalation / Defense Evasion",
        "description": "Image Loaded: Loading of unusual DLLs may indicate process injection."
    },
    "11": {
        "technique": "T1105 - Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "File Created: May indicate downloading of malware tools."
    },
    "12": {
        "technique": "T1112 - Modify Registry",
        "tactic": "Defense Evasion / Persistence",
        "description": "Registry Object Create/Delete: Changes to persistence mechanisms."
    },
    "13": {
        "technique": "T1112 - Modify Registry",
        "tactic": "Defense Evasion / Persistence",
        "description": "Registry Value Set: Modifying security configurations or persistence."
    },
    "15": {
        "technique": "T1566 - Phishing",
        "tactic": "Initial Access",
        "description": "FileStream Created: Often associated with files downloaded from the internet."
    },
    "22": {
        "technique": "T1071 - Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "DNS Query: Resolution of suspicious domains or C2 infrastructure."
    }
}

from .ai_client import AIClient

ai_client = AIClient()

import concurrent.futures

def map_to_mitre(df):
    """
    Appends MITRE Tactic and Technique information to the DataFrame.
    Uses rule-based mapping for Sysmon and AI for others.
    """
    if df.empty:
        return df

    def get_mitre_info(row):
        # 1. Rule-based check for Sysmon
        if "EventID" in row and str(row["EventID"]) in SYSMON_MITRE_MAP:
            return SYSMON_MITRE_MAP[str(row["EventID"])]
        
        # 2. AI Fallback for context-aware mapping on anomalies
        if row.get("anomaly_score") == -1:
            log_text = row.get("line", str(row.to_dict()))
            ai_info = ai_client.map_to_mitre(log_text)
            if ai_info and ai_info.get("technique") != "N/A":
                return ai_info

        return {
            "technique": "N/A",
            "tactic": "N/A",
            "description": "N/A"
        }

    # Parallelize the AI mapping
    rows = [row for _, row in df.iterrows()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        mitre_data_list = list(executor.map(get_mitre_info, rows))

    df["mitre_technique"] = [x["technique"] for x in mitre_data_list]
    df["mitre_tactic"] = [x["tactic"] for x in mitre_data_list]
    df["mitre_description"] = [x["description"] for x in mitre_data_list]
    
    return df
