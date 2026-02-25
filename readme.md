# 🛡️ SafeClick – Intelligent URL Security Analyzer

SafeClick is a modular Flask-based web application that analyzes URLs for phishing, malicious redirects, suspicious domains, and unsafe patterns using a dynamic risk scoring system.

It combines heuristic detection techniques with Google Safe Browsing threat intelligence to provide structured security analysis.

---

## 🚀 Overview

SafeClick scans URLs in real-time and generates:

- Risk Score (0–100)
- Risk Level (Safe / Medium Risk / High Risk)
- Technical Breakdown
- Redirect Analysis
- Domain Intelligence
- Google Safe Browsing Detection
- Malicious URL Reporting
- Persistent Database Logging

---

## 🎯 Problem Statement

Users frequently receive unknown links through:

- Emails  
- WhatsApp messages  
- Social media  
- QR codes  
- Shortened URLs  

These links may:

- Redirect multiple times  
- Hide phishing pages  
- Use suspicious domain tricks  
- Be listed in security blacklists  

SafeClick allows users to verify URL safety before clicking.

---

## 🏗️ System Architecture
# 🛡️ SafeClick – Intelligent URL Security Analyzer

SafeClick is a modular Flask-based web application that analyzes URLs for phishing, malicious redirects, suspicious domains, and unsafe patterns using a dynamic risk scoring system.

It combines heuristic detection techniques with Google Safe Browsing threat intelligence to provide structured security analysis.

---

## 🚀 Overview

SafeClick scans URLs in real-time and generates:

- Risk Score (0–100)
- Risk Level (Safe / Medium Risk / High Risk)
- Technical Breakdown
- Redirect Analysis
- Domain Intelligence
- Google Safe Browsing Detection
- Malicious URL Reporting
- Persistent Database Logging

---

## 🎯 Problem Statement

Users frequently receive unknown links through:

- Emails  
- WhatsApp messages  
- Social media  
- QR codes  
- Shortened URLs  

These links may:

- Redirect multiple times  
- Hide phishing pages  
- Use suspicious domain tricks  
- Be listed in security blacklists  

SafeClick allows users to verify URL safety before clicking.

---

## 🏗️ System Architecture

User (Browser)
↓
Frontend (HTML + JavaScript)
↓
Flask Backend (app.py)
↓
Security Modules
↓
SQLite Database


---

## 🛠️ Technology Stack

| Layer       | Technology              |
|------------|--------------------------|
| Frontend   | HTML5, CSS3, JavaScript  |
| Backend    | Python, Flask            |
| Database   | SQLite                   |
| HTTP Calls | requests library         |
| API        | Google Safe Browsing API |

---

## 📁 Project Structure


---

## ⚙️ Features

### 🔁 Redirect Analysis
- Counts redirect chain
- Detects redirect loops
- Detects domain mismatch
- Flags multiple redirects

---

### 🧠 Pattern Detection
- Suspicious keywords
- URL length analysis
- IP address usage
- Excessive subdomains
- Suspicious TLD detection

---

### 🌐 Domain Intelligence
- SSL presence check
- Newly registered domain detection
- Domain-based risk scoring

---

### 🛑 Google Safe Browsing Integration
Detects:
- Malware
- Social engineering
- Unwanted software

---

### 📊 Risk Scoring System

Risk Score is calculated from multiple modules.

| Score Range | Risk Level     |
|------------|----------------|
| 0–39       | SAFE           |
| 40–74      | MEDIUM RISK    |
| 75–100     | HIGH RISK      |

---

### 🚨 Report Malicious URLs

If risk score exceeds threshold:
- Report button appears
- URL + domain stored in database
- Logged in `reported_urls` table

---

### 💾 Database Logging

All scans are stored in:

**scan_results table**

| Column        | Type    |
|--------------|---------|
| id           | INTEGER |
| original_url | TEXT    |
| expanded_url | TEXT    |
| risk_level   | TEXT    |
| total_score  | INTEGER |
| pattern_data | TEXT    |
| domain_data  | TEXT    |
| redirect_data| TEXT    |
| scanned_at   | TEXT    |

---

**reported_urls table**

| Column      | Type    |
|------------|---------|
| id         | INTEGER |
| url        | TEXT    |
| domain     | TEXT    |
| reported_at| TEXT    |

---

## 🔌 API Endpoints

| Route     | Method | Description              |
|----------|--------|--------------------------|
| `/`      | GET    | Homepage                 |
| `/scan`  | POST   | Analyze URL              |
| `/report`| POST   | Report malicious URL     |
| `/reports` | GET  | View reported URLs       |

---

## ▶️ How to Run

### 1️⃣ Clone Repository
git clone https://github.com/your-username/safeclick.git

cd safeclick


---

### 2️⃣ Create Virtual Environment

python -m venv venv
source venv/bin/activate # Mac/Linux
venv\Scripts\activate # Windows

---

### 3️⃣ Install Dependencies
pip install flask requests

---

### 4️⃣ Add Google Safe Browsing API Key

In `config.py`:
GOOGLE_SAFE_BROWSING_API_KEY = "YOUR_API_KEY"
ENABLE_GOOGLE_CHECK = True

---

### 5️⃣ Run Application
python app.py

Open in browser:
http://127.0.0.1:5000


---

## 🚧 Limitations

- WHOIS checks may fail for some domains
- Requires valid Google API key
- Does not sandbox webpage content
- Not a full antivirus solution

---

## 🔮 Future Improvements

- VirusTotal API integration
- Machine learning phishing detection
- Admin dashboard
- Rate limiting
- Community blacklist system
- Browser extension version

---

## 🧠 Key Learnings

- Modular Flask architecture
- REST API design
- Risk scoring system design
- Threat intelligence API integration
- SQLite database handling
- Frontend-backend communication
- Debugging full-stack applications

---

## 👩‍💻 Author

Aishwarya Prasad  
Cybersecurity Enthusiast | Backend Developer

---

If you found this project useful, consider giving it a ⭐ on GitHub!




