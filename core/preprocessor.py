import pandas as pd
import re
from collections import Counter

def preprocess_features(df):
    """
    Enhanced preprocessing for anomaly detection in logs, supporting both 
    raw text and structured Sysmon logs.
    """
    # Create copy to avoid modifying original
    orig_df = df.copy()
    
    # 1. Basic Type Detection (for raw logs)
    def detect_type(log_line):
        if not isinstance(log_line, str): return "INFO"
        if "ERROR" in log_line: return "ERROR"
        elif "WARNING" in log_line: return "WARNING"
        elif "SUMMARY" in log_line: return "SUMMARY"
        else: return "INFO"
    
    if "type" not in df.columns:
        df["type"] = df["line"].apply(detect_type)
    
    # 2. Extract Message Content (for raw logs)
    def extract_message(log_line):
        if not isinstance(log_line, str): return ""
        parts = log_line.split()
        return " ".join(parts[2:]) if len(parts) > 2 else ""
    
    if "message" not in df.columns:
        df["message"] = df["line"].apply(extract_message)
    
    # 3. Sysmon Specific Encoding
    # EventID is a strong feature for Sysmon
    if "EventID" in df.columns:
        df["event_id_code"] = pd.to_numeric(df["EventID"], errors='coerce').fillna(0)
    else:
        df["event_id_code"] = 0
        
    # Process attributes
    df["is_sysmon"] = 1 if "EventID" in df.columns else 0
    df["has_suspicious_process"] = df.get("Image", pd.Series([""]*len(df))).apply(
        lambda x: 1 if x and any(term in str(x).lower() for term in ["powershell", "cmd.exe", "whoami", "temp"]) else 0
    )

    # 4. Network Specific Features (for PCAP)
    is_network_traffic = 1 if "Protocol" in df.columns else 0
    df["is_network"] = is_network_traffic
    
    suspicious_ports = [4444, 139, 445, 3389, 5900, 22, 21]
    def check_ports(line):
        return 1 if any(f":{p}" in str(line) or f" {p} " in str(line) for p in suspicious_ports) else 0
    
    df["has_suspicious_port"] = df["line"].apply(check_ports)

    # 5. Standard Encoding
    mapping = {"ERROR": 0, "WARNING": 1, "INFO": 2, "SUMMARY": 3}
    df["type_code"] = df["type"].map(mapping).fillna(2)
    
    # Keywords
    df["has_failure"] = df["message"].apply(lambda x: 1 if re.search(r'fail(ed|ure)?', str(x).lower()) else 0)
    df["has_exception"] = df["message"].apply(lambda x: 1 if "exception" in str(x).lower() else 0)
    df["is_unauthorized"] = df["message"].apply(lambda x: 1 if "unauthorized" in str(x).lower() else 0)
    df["is_connection_issue"] = df["message"].apply(lambda x: 1 if any(term in str(x).lower() for term in ["connection", "network", "latency"]) or is_network_traffic else 0)
    
    # 6. Frequency and Length
    message_counts = Counter(df["message"])
    df["message_frequency"] = df["message"].apply(lambda x: message_counts[x])
    df["msg_len"] = df["message"].apply(len)
    df["has_error"] = (df["type"] == "ERROR").astype(int)
    df["has_number"] = df["message"].apply(lambda x: 1 if re.search(r'\d+', str(x)) else 0)
    
    # 7. Sequential Behavior Modeling (New)
    df["sequential_density"] = df.reset_index().index.to_series().rolling(window=5).count().fillna(1) / 5
    
    selected_cols = ["type_code", "msg_len", "has_error", "has_failure", 
                     "has_exception", "is_unauthorized", "is_connection_issue", 
                     "message_frequency", "has_number", "event_id_code", 
                     "is_sysmon", "has_suspicious_process", "sequential_density",
                     "is_network", "has_suspicious_port"]
    
    return df[selected_cols]
