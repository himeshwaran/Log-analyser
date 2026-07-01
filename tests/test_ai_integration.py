import unittest
from unittest.mock import MagicMock, patch
import pandas as pd
from core.ai_client import AIClient
from core.mitre_mapper import map_to_mitre
from core.summarizer import generate_smart_insight

class TestAIIntegration(unittest.TestCase):
    @patch('core.ai_client.AIClient._call_openrouter')
    def test_ai_parsing(self, mock_call):
        mock_call.return_value = '{"Timestamp": "2024-03-13", "Level": "ERROR", "Message": "Failed login"}'

        client = AIClient()
        res = client.parse_log_line("Mar 13 10:00:00 server sshd[123]: Failed password for root")
        self.assertEqual(res["Level"], "ERROR")
        self.assertEqual(res["Message"], "Failed login")

    @patch('core.ai_client.AIClient.map_to_mitre')
    def test_mitre_ai_mapping(self, mock_map):
        mock_map.return_value = {
            "technique": "T1110 - Brute Force",
            "tactic": "Credential Access",
            "description": "Repeated failed logins"
        }
        
        # Must include anomaly_score: -1 to trigger AI fallback mapping
        df = pd.DataFrame([{"line": "Failed password for root from 1.2.3.4", "anomaly_score": -1}])
        df_mapped = map_to_mitre(df)
        
        self.assertEqual(df_mapped.iloc[0]["mitre_tactic"], "Credential Access")

    @patch('core.ai_client.AIClient.generate_attack_narrative')
    def test_summarizer_ai_narrative(self, mock_narrative):
        mock_narrative.return_value = "The attacker attempted a brute force."
        
        df = pd.DataFrame([{"line": "log1", "is_anomaly": True}])
        stats = {"total_logs": 10, "anomaly_count": 1, "anomaly_rate": 10}
        
        summary = generate_smart_insight(df, stats)
        self.assertIn("AI-Powered Attack Progression Narrative", summary)
        self.assertIn("attacker attempted a brute force", summary)

if __name__ == '__main__':
    unittest.main()

