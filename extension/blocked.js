const params = new URLSearchParams(window.location.search);
const url = params.get("url") || "Unknown URL";
const risk = parseFloat(params.get("risk") || "0");
const conf = parseFloat(params.get("conf") || "0");

document.getElementById("blockedUrl").textContent = url;
document.getElementById("riskVal").textContent = risk.toFixed(1) + "%";
document.getElementById("confVal").textContent = conf.toFixed(1) + "%";

setTimeout(() => {
    document.getElementById("meterFill").style.width = risk + "%";
}, 100);

document.getElementById("btnBack").addEventListener("click", () => {
    chrome.tabs.update({ url: "chrome://newtab" });
});

document.getElementById("btnProceed").addEventListener("click", () => {
    const originalUrl = params.get("original") || url;
    try {
        const domain = new URL(originalUrl).hostname;
        chrome.runtime.sendMessage({ action: "WHITELIST_DOMAIN", domain }, () => {
            window.location.href = originalUrl;
        });
    } catch (_) {
        window.location.href = originalUrl;
    }
});