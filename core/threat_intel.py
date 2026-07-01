import re
import requests

def extract_iocs(df):
    """
    Extracts IPs, Domain-like strings, and potential Hashes from the log messages.
    """
    if "message" not in df.columns:
        return []

    # Regex patterns
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    # Simple hash patterns (MD5/SHA1/SHA256)
    hash_pattern = r'\b[a-fA-F0-9]{32,64}\b'
    
    all_iocs = set()
    
    for msg in df["message"].astype(str):
        ips = re.findall(ip_pattern, msg)
        hashes = re.findall(hash_pattern, msg)
        all_iocs.update([(ip, "IP") for ip in ips])
        all_iocs.update([(h, "Hash") for h in hashes])
    
    return [{"value": val, "type": t} for val, t in all_iocs]

def get_ioc_reputation(ioc_value, ioc_type, api_key=None):
    """
    Fetches reputation for a given IOC using VirusTotal v3 API.
    """
    if not api_key:
        return {"status": "Mock", "score": 0, "provider": "No API Key"}
    
    headers = {"x-apikey": api_key}
    
    # VT v3 endpoints
    if ioc_type == "IP":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}"
    else: # Hash
        url = f"https://www.virustotal.com/api/v3/files/{ioc_value}"
        
    try:
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json().get("data", {})
            attributes = data.get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            
            # Determine status
            if malicious > 3:
                status = "Malicious"
            elif malicious > 0 or suspicious > 0:
                status = "Suspicious"
            else:
                status = "Clean"
                
            # Score (normalized to 100 based on malicious detections)
            # Typically VT has 70+ engines
            score = min(100, (malicious * 10)) 
            
            return {
                "status": status,
                "score": score,
                "provider": "VirusTotal v3",
                "details": f"{malicious} engines flagged as malicious"
            }
        elif response.status_code == 401:
            return {"status": "Error", "score": 0, "provider": "VT (Invalid API Key)"}
        elif response.status_code == 429:
            return {"status": "Wait", "score": 0, "provider": "VT (Rate Limited)"}
        else:
            return {"status": "Unknown", "score": 0, "provider": f"VT (HTTP {response.status_code})"}
            
    except Exception as e:
        return {"status": "Error", "score": 0, "provider": f"VT Connector ({str(e)})"}
