# core/parser.py

import os
import re
import pandas as pd
import xml.etree.ElementTree as ET
import Evtx.Evtx as evtx

# Regex to match timestamps like "2025-03-27 10:00:36"
TIMESTAMP_REGEX = r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s*"

def parse_evtx_file(file_path):
    """
    Parses a Windows .evtx file and extracts relevant fields as a DataFrame.
    """
    entries = []
    with evtx.Evtx(file_path) as log:
        for record in log.records():
            try:
                # Get XML representation of the record
                xml_str = record.xml()
                root = ET.fromstring(xml_str)
                
                # Namespace handling for Windows Event XML
                ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
                
                # Extract System data
                system = root.find('ns:System', ns)
                event_id = system.find('ns:EventID', ns).text if system is not None else "0"
                
                # Extract EventData (Sysmon specific fields are here)
                event_data = root.find('ns:EventData', ns)
                data_dict = {"EventID": event_id, "line": xml_str[:200] + "..."} # Default fallback
                
                if event_data is not None:
                    for data in event_data.findall('ns:Data', ns):
                        name = data.get('Name')
                        if name:
                            data_dict[name] = data.text
                
                # If it's a Sysmon process creation (EventID 1), use better 'line' representation
                if event_id == "1":
                    data_dict["line"] = f"Process Create: {data_dict.get('Image', 'Unknown')} | {data_dict.get('CommandLine', '')}"
                elif event_id == "3":
                    data_dict["line"] = f"Network Connection: {data_dict.get('Image', 'Unknown')} -> {data_dict.get('DestinationIp', 'Unknown')}"
                
                entries.append(data_dict)
            except Exception as e:
                print(f"Error parsing record: {e}")
                continue
                
    return pd.DataFrame(entries)

from scapy.all import rdpcap, IP, TCP, UDP, ICMP

def parse_pcap_file(file_path):
    """
    Parses a .pcap file and extracts packet metadata.
    """
    packets = rdpcap(file_path)
    entries = []
    
    for i, pkt in enumerate(packets):
        if IP in pkt:
            proto = "Other"
            if TCP in pkt: proto = "TCP"
            elif UDP in pkt: proto = "UDP"
            elif ICMP in pkt: proto = "ICMP"
            
            entry = {
                "Timestamp": float(pkt.time),
                "SourceIp": pkt[IP].src,
                "DestinationIp": pkt[IP].dst,
                "Protocol": proto,
                "Length": len(pkt),
                "line": f"Packet {i}: {pkt[IP].src} -> {pkt[IP].dst} [{proto}] Len: {len(pkt)}"
            }
            entries.append(entry)
            
    return pd.DataFrame(entries)

from .ai_client import AIClient

ai_client = AIClient()

def parse_log_file(file_path):
    """
    Reads a .log, .txt, .evtx, or .pcap file and returns a DataFrame.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    if file_path.endswith(".evtx"):
        return parse_evtx_file(file_path)
    
    if file_path.endswith(".pcap"):
        return parse_pcap_file(file_path)

    if not (file_path.endswith(".log") or file_path.endswith(".txt")):
        raise ValueError("Only .log, .txt, .evtx, or .pcap files are supported.")

    log_entries = []

    with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
        for line in file:
            raw_line = line.strip()
            if raw_line:
                # 1. Clean timestamp
                cleaned_line = re.sub(TIMESTAMP_REGEX, "", raw_line)
                
                # 2. Try rule-based parsing (simplified here, but can be expanded)
                # For now, we'll try AI parsing as a "smart" fallback for unstructured logs
                entry = {"line": cleaned_line}
                
                # If the line looks complex (e.g., contains more than just a simple message), try AI
                # DISABLED: Consumes too much free API quota per line.
                # if len(cleaned_line.split()) > 5:
                #     ai_parsed = ai_client.parse_log_line(raw_line)
                #     if ai_parsed:
                #         entry.update(ai_parsed)
                
                log_entries.append(entry)

    return pd.DataFrame(log_entries)
