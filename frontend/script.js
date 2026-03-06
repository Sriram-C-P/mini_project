async function scanURL() {
    const urlInput = document.getElementById("urlInput").value;
    const resultBox = document.getElementById("resultBox");
    const resultText = document.getElementById("resultText");
    const confidenceText = document.getElementById("confidenceText");
    const riskMeterFiller = document.getElementById("riskMeterFiller");
    const btn = document.querySelector("button");

    if (!urlInput) {
        alert("Please enter a URL");
        return;
    }

    resultBox.classList.remove("hidden", "safe", "phishing");
    resultText.innerText = "Scanning...";
    confidenceText.innerText = "";
    if (riskMeterFiller) riskMeterFiller.style.width = "0%";
    resultBox.classList.add("safe"); // Temp styling
    btn.disabled = true;
    btn.innerText = "Scanning...";

    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ url: urlInput })
        });
        
        const data = await response.json();
        
        resultBox.classList.remove("safe", "phishing");
        
        if (data.status === "success") {
            const isPhishing = data.result === "PHISHING";
            if (isPhishing) {
                resultBox.classList.add("phishing");
                resultText.innerText = "⚠️ PHISHING DETECTED";
            } else {
                resultBox.classList.add("safe");
                resultText.innerText = "✅ LEGITIMATE WEBSITE";
            }
            confidenceText.innerText = `Confidence: ${data.confidence.toFixed(2)}%`;
            if (riskMeterFiller) {
                riskMeterFiller.style.width = `${data.confidence.toFixed(2)}%`;
                riskMeterFiller.style.background = isPhishing ? "#ff4d4f" : "#52c41a";
            }
        } else {
            resultBox.classList.add("phishing");
            resultText.innerText = "❌ ERROR SCANNING";
            confidenceText.innerText = data.message || "Failed to scan URL.";
        }
    } catch (err) {
        resultBox.classList.remove("safe", "phishing");
        resultBox.classList.add("phishing");
        resultText.innerText = "❌ CONNECTION ERROR";
        confidenceText.innerText = "Failed to connect to the server.";
    } finally {
        btn.disabled = false;
        btn.innerText = "Scan URL";
    }
}
