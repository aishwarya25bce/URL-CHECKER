let lastScanResult = null;

async function scanURL() {

    const url = document.getElementById("urlInput").value;

    if (!url) return;

    // 🔥 Reset UI before new scan
    const oldWarning = document.getElementById("google-warning");
    if (oldWarning) oldWarning.remove();

    document.getElementById("risk-bar").style.width = "0%";
    document.getElementById("risk-percentage").innerText = "";
    document.getElementById("full-details").innerHTML = "";

    try {
        const response = await fetch("/scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: url })
        });

        const data = await response.json();

        lastScanResult = data;
        displayResult(data);

    } catch (error) {
        console.error("Scan failed:", error);
    }
}

function displayResult(data) {

    // Remove old Google warning before showing new result
    const oldWarning = document.getElementById("google-warning");
    if (oldWarning) oldWarning.remove();
    
    document.getElementById("result-section").classList.remove("hidden");

    const score = data.risk_score.total_score;
    document.getElementById("risk-bar").style.width = score + "%";
    document.getElementById("risk-percentage").innerText = score + "%";

    if (score > 70) {
        document.getElementById("risk-bar").style.background = "red";
    } else if (score > 40) {
        document.getElementById("risk-bar").style.background = "orange";
    } else {
        document.getElementById("risk-bar").style.background = "green";
    }

    document.getElementById("summary").innerText =
        "Risk Level: " + data.risk_score.risk_level;

    if (score >= 75) {
        document.getElementById("report-btn").classList.remove("hidden");
    }

    async function reportCurrentURL() {
        if (!lastScanResult) return;

        await fetch("/report", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                url: lastScanResult.original_url
            })
        });

    alert("URL reported successfully!");
}
    // 🔥 Google Threat Warning
    if (data.threat_intel && data.threat_intel.is_malicious) {

        const warningBox = document.createElement("div");
        warningBox.id = "google-warning";
        warningBox.innerHTML = `
            🚨 <strong>Warning:</strong> This URL is listed in 
            <strong>Google Safe Browsing</strong> as unsafe.
        `;

        warningBox.classList.add("threat-warning");

        const resultSection = document.getElementById("result-section");

        // Remove old warning if exists
        const oldWarning = document.getElementById("google-warning");
        if (oldWarning) oldWarning.remove();

        resultSection.prepend(warningBox);
}
}

function toggleDetails() {
    const details = document.getElementById("full-details");
    details.classList.toggle("hidden");

    if (!lastScanResult) return;

    const pattern = lastScanResult.pattern_analysis;

    details.innerHTML = `
        <h3>Technical Details</h3>

        <p><strong>Expanded URL:</strong> ${lastScanResult.expanded_url}</p>

        <p><strong>Domain:</strong> ${lastScanResult.domain_info.domain}</p>

        <p><strong>Resolved IP:</strong> ${lastScanResult.domain_info.ip_address || "Unavailable"}</p>


        <hr style="margin:15px 0; opacity:0.3;">

        <h4>Pattern Analysis</h4>

        <p><strong>URL Length:</strong> ${pattern.url_length}</p>
        <p><strong>Suspicious Keywords:</strong> ${
            pattern.suspicious_keywords.length > 0
                ? pattern.suspicious_keywords.join(", ")
                : "None"
        }</p>
        <p><strong>Uses IP Address:</strong> ${pattern.uses_ip_address ? "Yes" : "No"}</p>
        <p><strong>Too Many Subdomains:</strong> ${pattern.too_many_subdomains ? "Yes" : "No"}</p>
        <p><strong>Suspicious TLD:</strong> ${pattern.suspicious_tld ? "Yes" : "No"}</p>
    `;
}

function reportURL() {
    alert("URL reported to security database.");
}

function startQR() {
    document.getElementById("qr-reader").style.display = "block";

    const qr = new Html5Qrcode("qr-reader");
    qr.start(
        { facingMode: "environment" },
        { fps: 10, qrbox: 250 },
        (decodedText) => {
            document.getElementById("urlInput").value = decodedText;
            qr.stop();
            document.getElementById("qr-reader").style.display = "none";
        }
    );
}
