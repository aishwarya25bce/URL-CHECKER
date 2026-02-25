# app.py

from flask import Flask, request, jsonify, render_template
from config import Config
from modules.database import create_table, create_report_table, save_reported_url


# Core modules
from modules.url_expander import expand_url
from modules.redirect_checker import check_redirects
from modules.pattern_checker import analyze_url_patterns
from modules.domain_checker import check_domain_info
from modules.risk_scorer import calculate_risk_score
from modules.database import create_table, save_scan_result, get_all_scans

# 🔥 NEW: Google Threat Intelligence
from modules.threat_checker import check_google_safe_browsing


app = Flask(__name__)
app.config.from_object(Config)

# Auto-create DB table
create_table()
create_report_table()


# --------------------------------------------------
# FRONTEND ROUTE
# --------------------------------------------------

@app.route("/")
def home():
    return render_template("index.html")


# --------------------------------------------------
# SCAN API
# --------------------------------------------------

@app.route("/scan", methods=["POST"])
def scan_url():
    try:
        data = request.get_json()

        if not data or "url" not in data:
            return jsonify({"error": "No URL provided"}), 400

        original_url = data["url"]

        # 1️⃣ Expand URL
        expanded_url = expand_url(original_url)

        # 2️⃣ Redirect Analysis
        redirect_result = check_redirects(expanded_url)

        # 3️⃣ Pattern Analysis
        pattern_result = analyze_url_patterns(expanded_url)

        # 4️⃣ Domain Intelligence
        domain_result = check_domain_info(expanded_url)

        # 5️⃣ Google Safe Browsing Check
        google_result = check_google_safe_browsing(expanded_url)

        # 6️⃣ Calculate Base Risk
        risk_result = calculate_risk_score(
            redirect_result,
            pattern_result,
            domain_result
        )

        # 7️⃣ Add Google Risk Points
        risk_result["total_score"] += google_result["risk_points"]

        # Cap at 100
        if risk_result["total_score"] > 100:
            risk_result["total_score"] = 100

        # Force HIGH RISK if blacklisted
        if google_result["is_malicious"]:
            risk_result["risk_level"] = "HIGH RISK"

        # 8️⃣ Combine final result
        final_result = {
            "original_url": original_url,
            "expanded_url": expanded_url,
            "redirects": redirect_result,
            "pattern_analysis": pattern_result,
            "domain_info": domain_result,
            "risk_score": risk_result,
            "threat_intel": google_result
        }

        # 9️⃣ Save to database
        save_scan_result(final_result)

        return jsonify(final_result)

    except Exception as e:
        return jsonify({
            "error": "Scan failed",
            "details": str(e)
        }), 500


# --------------------------------------------------
# HISTORY API
# --------------------------------------------------

@app.route("/history", methods=["GET"])
def history():
    try:
        scans = get_all_scans()
        return jsonify(scans)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# --------------------------------------------------
# REPORTED URL 
# --------------------------------------------------

@app.route("/report", methods=["POST"])
def report_url():
    try:
        data = request.get_json()
        url = data.get("url")

        if not url:
            return jsonify({"error": "No URL provided"}), 400

        save_reported_url(url)

        return jsonify({"message": "URL reported successfully"})

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# --------------------------------------------------
# RUN SERVER
# --------------------------------------------------

if __name__ == "__main__":
    create_table()
    create_report_table()  
    app.run(debug=True)