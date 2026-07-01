import pandas as pd

from .ai_client import AIClient

ai_client = AIClient()

def generate_smart_insight(df, stats):
    """
    Generates a human-like, AI-style summary of the log analysis.
    Uses Gemini to generate a cohesive incident narrative.
    """
    if df is None or stats is None:
        return "No data available for analysis summary."

    total = stats.get("total_logs", 0)
    anomalies = stats.get("anomaly_count", 0)
    rate = stats.get("anomaly_rate", 0)
    errors = stats.get("error_count", 0)

    # 1. Overall Security Posture
    posture = "🟢 HEALTHY"
    if rate > 5: posture = "🟡 CAUTION"
    if rate > 15 or errors > 20: posture = "🔴 HIGH RISK"

    # 2. Key Findings
    insights = []
    
    # Check for MITRE tactics
    if "mitre_tactic" in df.columns:
        tactic_counts = df[df["mitre_tactic"] != "N/A"]["mitre_tactic"].value_counts()
        if not tactic_counts.empty:
            top_tactic = tactic_counts.index[0]
            insights.append(f"The most prevalent threat tactic detected is **{top_tactic}**.")
    
    # Check for suspicious processes (enhanced with AI context if available)
    if "Image" in df.columns:
        suspicious = ["powershell", "cmd.exe", "whoami", "temp"]
        found_proc = []
        for p in suspicious:
            if df["Image"].str.contains(p, case=False, na=False).any():
                found_proc.append(p)
        if found_proc:
            insights.append(f"Spotted execution of sensitive binaries: `{', '.join(found_proc)}`.")

    # 3. AI Attack Narrative (Enhanced)
    narrative = ""
    anomalies_df = df[df.get("is_anomaly", False) == True] if "is_anomaly" in df.columns else df.head(10)
    
    if not anomalies_df.empty:
        # Convert top anomalies to list of dicts for AI context
        anomalies_list = anomalies_df.head(15).to_dict('records')
        ai_narrative = ai_client.generate_attack_narrative(anomalies_list)
        
        if ai_narrative:
            narrative = f"<div class='ai-narrative mt-3'><h6>🛡️ AI-Powered Attack Progression Narrative:</h6>"
            narrative += f"<p>{ai_narrative.replace('\n', '<br>')}</p></div>"

    # 4. Construction of the Summary
    summary = f"<div class='security-insight'>"
    summary += f"<p><strong>Overall Status:</strong> <span class='badge bg-{'success' if posture == '🟢 HEALTHY' else 'warning' if posture == '🟡 CAUTION' else 'danger'}'>{posture}</span></p>"
    summary += f"<p>Based on unsupervised anomaly detection, I have audited <strong>{total}</strong> log entries. Out of these, <strong>{anomalies}</strong> entries ({rate:.1f}%) exhibit anomalous behavior.</p>"
    
    if narrative:
        summary += narrative

    if insights:
        summary += "<h6 class='mt-3'>Behavioral Context & Insights:</h6><ul>"
        for insight in insights:
            insight_html = insight.replace("**", "<strong>").replace("**", "</strong>").replace("`", "<code>").replace("`", "</code>")
            summary += f"<li>{insight_html}</li>"
        summary += "</ul>"
    
    summary += f"<p class='mt-3'><strong>Forensic Recommendation:</strong> "
    if posture == "🟢 HEALTHY":
        summary += "The environment appears stable. Baseline monitoring is sufficient."
    elif posture == "🟡 CAUTION":
        summary += "Review the flagged anomalies in the 'Anomalies' tab for tactical validation. The AI narrative above highlights potential entry points."
    else:
        summary += "<strong>High Priority Case!</strong> The AI-generated attack sequence suggests a determined adversary. Perform immediate host-based isolation and review the MITRE techniques identified."
    
    summary += "</div>"
    return summary
