import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from flask import Flask, request, render_template, send_file, redirect, url_for, flash
from werkzeug.utils import secure_filename
import datetime

from core.parser import parse_log_file
from core.preprocessor import preprocess_features
from core.anamoly_detector import detect_anomalies
from core.mitre_mapper import map_to_mitre
from core.summarizer import generate_smart_insight
from core.config_manager import load_config, save_config, get_setting
from core.threat_intel import extract_iocs, get_ioc_reputation

app = Flask(__name__)
app.secret_key = "security_first"

# Use absolute paths based on script location
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "logs")
STATIC_FOLDER = os.path.join(BASE_DIR, "static")
CSV_PATH = os.path.join(BASE_DIR, "anomalies.csv")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(STATIC_FOLDER, exist_ok=True)

# Global state to hold the last analysis
ANALYSIS_RESULTS = {
    "df_anomalies_html": "",
    "stats": {},
    "last_update": "",
    "chart_url": "",
    "mitre_data": [],
    "ai_insight": "",
    "pie_chart_url": "",
    "ioc_list": []
}

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        uploaded_file = request.files["logfile"]

        if not uploaded_file or uploaded_file.filename == "":
            flash("⚠️ No file selected!", "warning")
            return redirect(url_for("index"))

        if not (uploaded_file.filename.endswith(".log") or uploaded_file.filename.endswith(".txt") or uploaded_file.filename.endswith(".evtx") or uploaded_file.filename.endswith(".pcap")):
            flash("⚠️ Please upload a .log, .txt, .evtx, or .pcap file!", "danger")
            return redirect(url_for("index"))

        try:
            # Save uploaded file safely
            sec_filename = secure_filename(uploaded_file.filename)
            file_path = os.path.join(UPLOAD_FOLDER, sec_filename)
            uploaded_file.save(file_path)

            # 1. Parse → preprocess → detect anomalies
            df_parsed = parse_log_file(file_path)
            df_features = preprocess_features(df_parsed)
            
            # 2. Detect Anomalies
            contamination = 0.1
            df_anomalies = detect_anomalies(df_features, contamination=contamination)
            
            # 3. Join back original data
            for col in df_parsed.columns:
                if col not in df_anomalies.columns:
                    df_anomalies[col] = df_parsed[col]
            
            # 4. MITRE Mapping
            df_anomalies = map_to_mitre(df_anomalies)

            # 5. Calculate Stats
            total_logs = len(df_anomalies)
            anomaly_df = df_anomalies[df_anomalies["anomaly_score"] == -1]
            error_count = int(df_anomalies["has_error"].sum()) if "has_error" in df_anomalies.columns else 0
            
            stats = {
                "total_logs": total_logs,
                "anomaly_count": len(anomaly_df),
                "anomaly_rate": (len(anomaly_df) / total_logs * 100) if total_logs > 0 else 0,
                "error_count": error_count
            }
            ANALYSIS_RESULTS["stats"] = stats
            ANALYSIS_RESULTS["last_update"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            # 6. IOC Extraction & Reputation
            ioc_data = []
            if get_setting("auto_check_iocs"):
                import concurrent.futures
                extracted = extract_iocs(df_anomalies)
                vt_key = get_setting("vt_api_key")
                
                def fetch_rep(item):
                    rep = get_ioc_reputation(item["value"], item["type"], vt_key)
                    item.update(rep)
                    return item

                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
                    ioc_data = list(executor.map(fetch_rep, extracted))
            ANALYSIS_RESULTS["ioc_list"] = ioc_data

            # 7. Generate AI Insight
            ANALYSIS_RESULTS["ai_insight"] = generate_smart_insight(df_anomalies, stats)

            # 8. Prepare MITRE Data
            mitre_summary = []
            if "mitre_technique" in df_anomalies.columns:
                grouped = df_anomalies[df_anomalies["mitre_technique"] != "N/A"].groupby(["mitre_tactic", "mitre_technique", "mitre_description"]).size().reset_index(name='count')
                grouped = grouped.rename(columns={"mitre_tactic": "tactic", "mitre_technique": "technique", "mitre_description": "description"})
                mitre_summary = grouped.sort_values("count", ascending=False).to_dict('records')
            ANALYSIS_RESULTS["mitre_data"] = mitre_summary

            # 11. SIEM Metrics (Top IPs, Protocols)
            network_stats = {}
            if "Protocol" in df_anomalies.columns:
                network_stats["top_src_ips"] = df_anomalies["SourceIp"].value_counts().head(5).to_dict()
                network_stats["top_dst_ips"] = df_anomalies["DestinationIp"].value_counts().head(5).to_dict()
                network_stats["protocols"] = df_anomalies["Protocol"].value_counts().to_dict()
            ANALYSIS_RESULTS["network_stats"] = network_stats

            # 9. Visualizations
            plt.figure(figsize=(10, 4))
            colors = df_anomalies["anomaly_score"].map(lambda x: '#dc3545' if x == -1 else '#0d6efd')
            plt.bar(df_anomalies.index, df_anomalies["msg_len"], color=colors, alpha=0.7)
            plt.title("Security Event Timeline (Anomalies in Red)")
            plt.ylabel("Msg Length")
            plt.tight_layout()
            chart_filename = "anomaly_chart.png"
            plt.savefig(os.path.join(STATIC_FOLDER, chart_filename))
            plt.close()
            ANALYSIS_RESULTS["chart_url"] = chart_filename

            pie_filename = None
            if mitre_summary:
                plt.figure(figsize=(6, 6))
                tactic_counts = df_anomalies[df_anomalies["mitre_tactic"] != "N/A"]["mitre_tactic"].value_counts()
                if not tactic_counts.empty:
                    plt.pie(tactic_counts, labels=tactic_counts.index, autopct='%1.1f%%', colors=plt.cm.Paired(range(len(tactic_counts))))
                    plt.title("MITRE Tactic Distribution")
                    pie_filename = "tactic_pie.png"
                    plt.savefig(os.path.join(STATIC_FOLDER, pie_filename))
                plt.close()
            ANALYSIS_RESULTS["pie_chart_url"] = pie_filename
            
            # 10. Logs Table
            df_filtered = df_anomalies[
                (df_anomalies["anomaly_score"] == -1) | 
                (df_anomalies["has_error"] == 1)
            ]
            display_cols = ["type", "line", "anomaly_score"]
            if "EventID" in df_anomalies.columns: display_cols.insert(1, "EventID")
            
            ANALYSIS_RESULTS["df_anomalies_html"] = df_filtered[display_cols].to_html(classes="table table-striped table-hover", index=False)
            df_filtered.to_csv(CSV_PATH, index=False)

            return render_template("index.html", message="✅ Security Audit Complete!", active_page="home", last_update=ANALYSIS_RESULTS["last_update"])
        
        except Exception as e:
            import traceback
            print(traceback.format_exc())
            flash(f"⚠️ Audit Failure: {str(e)}", "danger")
            return redirect(url_for("index"))

    return render_template("index.html", active_page="home", last_update=ANALYSIS_RESULTS["last_update"])

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html", 
                         active_page="dashboard", 
                         stats=ANALYSIS_RESULTS["stats"], 
                         chart_url=ANALYSIS_RESULTS["chart_url"],
                         pie_chart_url=ANALYSIS_RESULTS.get("pie_chart_url"),
                         ai_insight=ANALYSIS_RESULTS.get("ai_insight"),
                         network_stats=ANALYSIS_RESULTS.get("network_stats", {}),
                         last_update=ANALYSIS_RESULTS["last_update"],
                         anomalies=ANALYSIS_RESULTS.get("df_anomalies_html"),
                         mitre_data=ANALYSIS_RESULTS.get("mitre_data", []),
                         ioc_list=ANALYSIS_RESULTS.get("ioc_list", []))

@app.route("/anomalies")
def anomalies():
    return render_template("anomalies.html", 
                         active_page="anomalies", 
                         anomalies=ANALYSIS_RESULTS.get("df_anomalies_html"),
                         last_update=ANALYSIS_RESULTS["last_update"])

@app.route("/mitre")
def mitre():
    return render_template("mitre.html", 
                         active_page="mitre", 
                         mitre_data=ANALYSIS_RESULTS["mitre_data"],
                         last_update=ANALYSIS_RESULTS["last_update"])

@app.route("/ioc")
def ioc():
    return render_template("ioc.html", 
                         active_page="ioc", 
                         ioc_list=ANALYSIS_RESULTS.get("ioc_list", []),
                         last_update=ANALYSIS_RESULTS["last_update"])

@app.route("/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        new_config = {
            "vt_api_key": request.form.get("vt_api_key", ""),
            "openrouter_api_key": request.form.get("openrouter_api_key", ""),
            "ai_summarizer_url": request.form.get("ai_summarizer_url", ""),
            "threat_intel_provider": request.form.get("threat_intel_provider", "Mock Intelligence"),
            "auto_check_iocs": "auto_check_iocs" in request.form
        }
        save_config(new_config)
        flash("✅ Settings saved successfully!", "success")
        return redirect(url_for("settings"))
    
    config = load_config()
    return render_template("settings.html", 
                         active_page="settings", 
                         config=config,
                         last_update=ANALYSIS_RESULTS["last_update"])

@app.route("/anomalies.csv")
def download_csv():
    if os.path.exists(CSV_PATH):
        return send_file(CSV_PATH, as_attachment=True)
    return "File not found", 404

if __name__ == "__main__":
    app.run(debug=True)