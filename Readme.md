# 🛡️ SIEM & ML-Powered Log Anomaly Detector

[![Deploy to Render](https://render.com/images/deploy-to-render.svg)](https://render.com)
[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A modern, AI-augmented Security Information and Event Management (SIEM) dashboard and log analyzer. It ingests system logs (`.log`, `.txt`), Windows Event Logs (`.evtx`), and Network Capture files (`.pcap`), parses them, detects anomalies using Machine Learning (Isolation Forest), maps discoveries to the **MITRE ATT&CK** framework, queries Threat Intelligence (VirusTotal API) for IOCs, and generates executive security summaries using Generative AI (LLMs via OpenRouter).

---

## 📸 Architecture & Workflow

```text
  [ Raw Logs ] ----> ( parser.py ) -----------------------------.
  [ Windows ]  ----> ( Windows EVTX XML Parser )                |
  [ Network ]  ----> ( Scapy PCAP Parser )                      v
                                                        [ Pandas DataFrame ]
                                                                |
                                                                v
                                                      ( preprocessor.py )
                                                    [ Feature Engineering ]
                                                                |
                                                                v
                                                      ( anamoly_detector.py )
                                                    [ Isolation Forest ML ]
                                                                |
       .--------------------------------------------------------'
       |
       +---> [ Rule-Based / AI IOC Extraction ] ---> ( VirusTotal API Reputation Check )
       |
       +---> [ MITRE ATT&CK Zero-Shot Mapping ] ---> ( Tactic / Technique Tagging )
       |
       v
  [ SIEM Web UI ] <--- ( Flask Web App / main.py ) <--- [ OpenRouter LLM Narrative ]
```

---

## 🚀 Key Features

*   **🔌 Multi-Format Ingestion**: Parsers for raw system logs (`syslog`, `auth.log`), Windows Event Logs (`.evtx` e.g., Sysmon process creation/network connections), and network packet captures (`.pcap`).
*   **🧠 Machine Learning Detection**: Employs an unsupervised **Isolation Forest** model to detect anomalous log patterns without relying solely on static, pre-defined rules.
*   **🛡️ MITRE ATT&CK Mapping**: Maps threat signatures and anomalous behavior directly to MITRE tactics (e.g., *Credential Access*, *Execution*, *Exfiltration*) using advanced heuristics and zero-shot LLM matching.
*   **🔍 VirusTotal Threat Intel**: Automatically extracts Indicator of Compromise (IOC) values like IP addresses and file hashes, checking their reputation score against VirusTotal v3 API.
*   **💬 Generative AI Incident Narratives**: Produces cohesive, chronological forensic attack narratives from anomalous logs using OpenRouter models (e.g., Llama 3.3).
*   **📊 Premium Interactive Dashboard**: Fully responsive web UI with charts (timeline distribution, MITRE tactic pie charts), statistics cards, detailed anomaly grids, and downloadable CSV audits.

---

## 🗂️ Project Structure

```text
siem-log-analyzer/
├── core/
│   ├── ai_client.py         # Interfaces with OpenRouter LLM APIs
│   ├── anamoly_detector.py  # Isolation Forest ML detection logic
│   ├── config_manager.py    # Loads and saves app configurations (Env / JSON)
│   ├── mitre_mapper.py      # Maps anomalies to MITRE tactics & techniques
│   ├── parser.py            # Log, EVTX (XML), and PCAP (Scapy) parsers
│   ├── preprocessor.py      # Feature engineering and text cleaning
│   ├── summarizer.py        # Prompts GenAI for smart executive insights
│   └── threat_intel.py      # IOC extraction and VirusTotal v3 Client
├── logs/                    # Folder containing sample logs & user uploads
├── static/                  # Generated analysis charts (timeline, pie charts)
├── templates/               # HTML templates (dashboard, settings, IOC grids)
├── tests/                   # Python unittest integration tests
├── .gitignore               # Clean git exclusion rules
├── config.json.template     # Template for configuring API credentials
├── main.py                  # Flask Application server entrypoint
├── models.txt               # AI model registry configurations
├── render.yaml              # Single-click deployment configuration for Render
└── requirements.txt         # Project package dependencies
```

---

## 🛠️ Installation & Local Setup

### Prerequisites
*   Python 3.10 or higher installed.
*   Wireshark / Npcap installed (required by `scapy` for reading `.pcap` files on Windows/Linux).

### 1. Clone & Navigate
```bash
git clone https://github.com/your-username/siem-log-analyzer.git
cd siem-log-analyzer
```

### 2. Create and Activate Virtual Environment
```bash
# Windows
python -m venv venv
.\venv\Scripts\activate

# macOS / Linux
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configuration Setup
Create a `.env` file in the root directory (or rename `config.json.template` to `config.json`) and populate your API credentials:

**Using a `.env` file (Recommended for Git/CI/CD):**
```env
OPENROUTER_API_KEY=your_openrouter_api_key_here
VT_API_KEY=your_virustotal_api_key_here
```

**Using the Web Interface:**
You can also run the app directly and configure keys in the **Settings** tab. The app will persist these settings locally in a Git-ignored `config.json`.

---

## 🏃‍♂️ Running the Application

Start the Flask server locally:
```bash
python main.py
```

The application will launch on `http://127.0.0.1:5000/`.

### Ingestion Flow:
1.  Navigate to the Home tab.
2.  Upload one of the sample logs in the `logs/` directory (e.g., PCAP capture or EVTX logs).
3.  The system parses, analyzes, runs ML anomaly detection, maps MITRE tactics, queries VirusTotal, and generates the AI incident narrative.
4.  Navigate to the **Dashboard**, **Anomalies**, **MITRE ATT&CK**, or **IOC Reputations** tabs to review results.
5.  Click **Download CSV** to export raw anomalies for your SIEM / SOAR integrations.

---

## 🧪 Running Tests

Ensure system imports and core helper components work correctly by running the test suite:
```bash
python -m unittest discover tests
```

---

## ☁️ Deployment to Render

This repository includes a `render.yaml` configuration for immediate deployment on [Render](https://render.com).

1.  Connect your GitHub repository to Render.
2.  Create a new **Blueprint** project.
3.  Render will automatically configure the Python environment, install `requirements.txt`, and run `python main.py` using Flask.
4.  Set your `OPENROUTER_API_KEY` and `VT_API_KEY` in the Render environment settings.

---

## 🛡️ License

This project is licensed under the MIT License - see the LICENSE file for details.