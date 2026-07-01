import json
import requests
from .config_manager import get_setting

class AIClient:
    def __init__(self):
        self.model_name = "nvidia/llama-3.3-nemotron-super-49b-v1.5"

    def _call_openrouter(self, prompt):
        api_key = get_setting("openrouter_api_key")
        if not api_key:
            return None

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        data = {
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt}]
        }
        
        try:
            response = requests.post("https://openrouter.ai/api/v1/chat/completions", headers=headers, json=data, timeout=30)
            response.raise_for_status()
            res_json = response.json()
            return res_json['choices'][0]['message']['content']
        except Exception as e:
            print(f"OpenRouter API Error: {e}")
            return None

    def parse_log_line(self, raw_line):
        """
        AI-based log parsing fallback. Returns a dict of fields.
        """
        prompt = f"""
        Parse the following raw log line into a JSON object with keys like 'Timestamp', 'Level', 'Component', and 'Message'.
        If it's a specific system log (like Linux auth.log), include relevant fields like 'User', 'IP', 'Service'.
        Raw log: "{raw_line}"
        Return ONLY valid JSON. Do not include markdown formatting or reasoning.
        """
        res = self._call_openrouter(prompt)
        if res:
            try:
                # Clean up markdown code blocks if present
                clean_res = res.strip().replace("```json", "").replace("```", "").strip()
                return json.loads(clean_res)
            except:
                return {"line": raw_line, "note": "AI parsing failed"}
        return None

    def map_to_mitre(self, log_entry_str):
        """
        Determines MITRE ATT&CK Tactic and Technique for a log entry.
        """
        prompt = f"""
        Analyze this log entry and map it to the MITRE ATT&CK framework.
        Log Entry: "{log_entry_str}"
        Return a JSON object with:
        "technique": (ID and Name, e.g., "T1110 - Brute Force"),
        "tactic": (e.g., "Credential Access"),
        "description": (Brief explanation of why it maps)
        If no clear mapping, return N/A for technique and tactic.
        Return ONLY valid JSON.
        """
        res = self._call_openrouter(prompt)
        if res:
            try:
                clean_res = res.strip().replace("```json", "").replace("```", "").strip()
                return json.loads(clean_res)
            except:
                pass
        return {"technique": "N/A", "tactic": "N/A", "description": "N/A"}

    def generate_attack_narrative(self, anomalies_list):
        """
        Synthesizes a chronological attack story from a list of anomalous logs.
        """
        if not anomalies_list:
            return "No significant attack patterns identified."

        api_key = get_setting("openrouter_api_key")
        if not api_key:
            return "🛡️ AI Narrative Disabled: Please add your OpenRouter API Key in the Settings tab to enable automated attack progression narratives and zero-shot MITRE mapping."
        
        logs_context = "\n".join([str(a) for a in anomalies_list[:20]]) # Limit context
        prompt = f"""
        You are a senior forensic analyst. Below is a list of anomalous log entries detected in a system.
        Write a cohesive, professional "Attack Progression Narrative" (2-3 paragraphs) explaining what the attacker likely did, 
        starting from initial access attempts to their final actions. Use plain English but keep it technical.
        Anomalous Logs:
        {logs_context}
        """
        
        res = self._call_openrouter(prompt)
        return res or "⚠️ AI narrative generation failed. Please check your internet connection or API quota."
