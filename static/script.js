
// ==========================================
// PHISHGUARD - PREMIUM SOC DASHBOARD
// URL + EMAIL PHISHING DETECTION
// ==========================================


// ==========================================
// 1. HTML ELEMENTS
// ==========================================

const tabs = document.querySelectorAll(".tab-btn");

const urlFields = document.getElementById("urlFields");
const emailFields = document.getElementById("emailFields");

const urlInput = document.getElementById("urlInput");
const senderInput = document.getElementById("senderInput");
const subjectInput = document.getElementById("subjectInput");
const emailInput = document.getElementById("emailInput");

const inputHelp = document.getElementById("inputHelp");
const analyzeBtn = document.getElementById("analyzeBtn");

const resultSection = document.getElementById("resultSection");
const resultDescription = document.getElementById("resultDescription");

const predictionStatus = document.getElementById("predictionStatus");
const riskScore = resultSection.querySelector("#riskScore");
const riskLevel = document.getElementById("riskLevel");
const riskProgress = document.getElementById("riskProgress");
const resultRiskBadge = document.getElementById("resultRiskBadge");

const urlScanDetails = document.getElementById("urlScanDetails");
const emailScanDetails = document.getElementById("emailScanDetails");

const reasonsDetails = document.getElementById("reasonsDetails");
const reasonsList = document.getElementById("reasonsList");

const totalScans = document.getElementById("totalScans");
const threatCount = document.getElementById("threatCount");
const safeCount = document.getElementById("safeCount");

const historyBody = document.getElementById("historyBody");

let currentMode = "url";
let isAnalyzing = false;

let riskChart = null;
let activityChart = null;


// ==========================================
// 2. SCANNER TABS
// ==========================================

tabs.forEach(tab => {

    tab.addEventListener("click", () => {

        if (isAnalyzing) return;

        tabs.forEach(item => item.classList.remove("active"));
        tab.classList.add("active");

        currentMode = tab.dataset.mode;

        resultSection.hidden = true;

        const securityPanel = document.getElementById(
            "securityDetailsPanel"
        );

        if (securityPanel) {
            securityPanel.hidden = true;
        }

        if (currentMode === "url") {

            urlFields.hidden = false;
            emailFields.hidden = true;

            inputHelp.innerHTML =
                '<i class="fa-solid fa-circle-info"></i> Enter a website URL as text. Do not open suspicious links.';

            analyzeBtn.innerHTML =
                '<i class="fa-solid fa-shield-halved"></i> Analyze Target <i class="fa-solid fa-arrow-right button-arrow"></i>';

            urlInput.focus();

        } else {

            urlFields.hidden = true;
            emailFields.hidden = false;

            inputHelp.innerHTML =
                '<i class="fa-solid fa-circle-info"></i> Enter the sender, subject and complete email message for phishing analysis.';

            analyzeBtn.innerHTML =
                '<i class="fa-solid fa-envelope"></i> Analyze Email <i class="fa-solid fa-arrow-right button-arrow"></i>';

            senderInput.focus();
        }
    });
});


// ==========================================
// 3. ANALYZE BUTTON
// ==========================================

analyzeBtn.addEventListener("click", () => {

    if (currentMode === "url") {
        analyzeURL();
    } else {
        analyzeEmail();
    }

});


// ==========================================
// 4. URL ENTER KEY
// ==========================================

urlInput.addEventListener("keydown", event => {

    if (event.key === "Enter") {
        event.preventDefault();
        analyzeURL();
    }

});


// ==========================================
// 5. EMAIL KEYBOARD SHORTCUT
// ==========================================

emailInput.addEventListener("keydown", event => {

    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
        event.preventDefault();
        analyzeEmail();
    }

});


// ==========================================
// 6. BUTTON LOADING STATE
// ==========================================

function setLoading(isLoading, message = "") {

    isAnalyzing = isLoading;
    analyzeBtn.disabled = isLoading;

    if (isLoading) {

        analyzeBtn.innerHTML =
            `<i class="fa-solid fa-spinner fa-spin"></i> ${message}`;

    } else {

        analyzeBtn.innerHTML = currentMode === "url"
            ? '<i class="fa-solid fa-shield-halved"></i> Analyze Target <i class="fa-solid fa-arrow-right button-arrow"></i>'
            : '<i class="fa-solid fa-envelope"></i> Analyze Email <i class="fa-solid fa-arrow-right button-arrow"></i>';
    }
}


// ==========================================
// 7. ANALYZE URL
// ==========================================

async function analyzeURL() {

    if (isAnalyzing) return;

    const url = urlInput.value.trim();

    if (!url) {
        alert("Please enter a URL.");
        urlInput.focus();
        return;
    }

    setLoading(true, "Analyzing Website...");
    resultSection.hidden = true;

    try {

        const response = await fetch("/api/analyze", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({ url })

        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "URL analysis failed.");
        }

        displayURLResult(data.result);

        await Promise.all([
            updateStatistics(),
            loadHistory(),
            loadAnalytics()
        ]);

    } catch (error) {

        alert(error.message || "Unable to connect to Flask server.");

        console.error("URL analysis error:", error);

    } finally {

        setLoading(false);
    }
}


// ==========================================
// 8. ANALYZE EMAIL
// ==========================================

async function analyzeEmail() {

    if (isAnalyzing) return;

    const sender = senderInput.value.trim();
    const subject = subjectInput.value.trim();
    const body = emailInput.value.trim();

    if (!sender || !subject || !body) {

        alert("Please enter sender email, subject and email message.");

        if (!sender) {
            senderInput.focus();
        } else if (!subject) {
            subjectInput.focus();
        } else {
            emailInput.focus();
        }

        return;
    }

    setLoading(true, "Analyzing Email...");
    resultSection.hidden = true;

    try {

        const response = await fetch("/api/analyze-email", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                sender: sender,
                subject: subject,
                body: body
            })

        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.message || "Email analysis failed.");
        }

        displayEmailResult(data.result);

    } catch (error) {

        alert(error.message || "Unable to analyze email.");

        console.error("Email analysis error:", error);

    } finally {

        setLoading(false);
    }
}


// ==========================================
// 9. DISPLAY URL ANALYSIS
// ==========================================

function displayURLResult(result) {

    const features = result.features || {};

    const ruleScore = Math.max(
        0,
        Math.min(100, Number(result.risk_score) || 0)
    );

    const mlScore = Math.max(
        0,
        Math.min(100, Number(result.ml_risk_score) || 0)
    );

    const mlLevel = result.ml_risk_level || "Unknown";

    const assessment =
        result.assessment || result.status || "Unable to Verify";

    resultSection.hidden = false;

    urlScanDetails.hidden = false;
    emailScanDetails.hidden = true;
    reasonsDetails.hidden = false;

    resultDescription.textContent =
        "Machine learning prediction and website legitimacy assessment.";

    predictionStatus.textContent =
        result.ml_prediction || "Not available";

    riskScore.textContent = mlScore.toFixed(2) + "%";

    riskLevel.textContent = mlLevel;

    riskProgress.style.width = mlScore + "%";

    setRiskColors(mlLevel);

    setResultBadge(assessment);

    document.getElementById("scannedURL").textContent =
        result.url || urlInput.value.trim();

    document.getElementById("httpsStatus").textContent =
        features.https === true ? "Enabled" :
        features.https === false ? "Not Enabled" : "Unknown";

    document.getElementById("hostnameValue").textContent =
        features.hostname || "Not available";

    document.getElementById("urlLength").textContent =
        features.url_length ?? "Not available";

    displayReasons(result.reasons);

    displaySecurityDetails(result, ruleScore);

    resultSection.scrollIntoView({
        behavior: "smooth",
        block: "nearest"
    });
}


// ==========================================
// 10. DISPLAY EMAIL ANALYSIS
// ==========================================

function displayEmailResult(result) {

    const score = Math.max(
        0,
        Math.min(100, Number(result.risk_score) || 0)
    );

    const level = result.risk_level || "Unknown";

    const status = result.status || "Unable to Assess";

    resultSection.hidden = false;

    urlScanDetails.hidden = true;
    emailScanDetails.hidden = false;
    reasonsDetails.hidden = false;

    // Result description
    resultDescription.textContent =
        "Email phishing detection and suspicious content assessment.";

    // Prediction
    predictionStatus.textContent = status;

    // Risk score
    riskScore.textContent = score + "%";

    // Risk level
    riskLevel.textContent = level;

    // Progress bar
    riskProgress.style.width = score + "%";

    setRiskColors(level);

    setResultBadge(status);

    // Email information
    document.getElementById("emailSenderValue").textContent =
        result.sender || senderInput.value.trim();

    document.getElementById("emailSubjectValue").textContent =
        result.subject || subjectInput.value.trim();

    const extractedURLs = Array.isArray(result.extracted_urls)
        ? result.extracted_urls
        : [];

    document.getElementById("emailLinksValue").textContent =
        extractedURLs.length;

    // Detection findings
    displayReasons(result.reasons);

    // Hide URL-only details panel
    const securityPanel = document.getElementById(
        "securityDetailsPanel"
    );

    if (securityPanel) {
        securityPanel.hidden = true;
    }

    resultSection.scrollIntoView({
        behavior: "smooth",
        block: "nearest"
    });
}


// ==========================================
// 11. RISK COLORS
// ==========================================

function setRiskColors(level) {

    const normalizedLevel = String(level).toLowerCase();

    if (normalizedLevel === "high") {

        riskProgress.style.background =
            "linear-gradient(90deg, #ff5268, #ff8793)";

        predictionStatus.style.color = "#ff6678";
        riskLevel.style.color = "#ff6678";

    } else if (normalizedLevel === "medium") {

        riskProgress.style.background =
            "linear-gradient(90deg, #e5a83f, #f5d17a)";

        predictionStatus.style.color = "#f5c76a";
        riskLevel.style.color = "#f5c76a";

    } else {

        riskProgress.style.background =
            "linear-gradient(90deg, #20b982, #35d99a)";

        predictionStatus.style.color = "#35d99a";
        riskLevel.style.color = "#35d99a";
    }
}


// ==========================================
// 12. RESULT BADGE
// ==========================================

function setResultBadge(status) {

    resultRiskBadge.textContent = status;

    resultRiskBadge.className = "risk-badge";

    const normalizedStatus = String(status).toLowerCase();

    if (
        normalizedStatus.includes("phishing") ||
        normalizedStatus.includes("high")
    ) {

        resultRiskBadge.classList.add("high");

    } else if (
        normalizedStatus.includes("suspicious") ||
        normalizedStatus.includes("medium")
    ) {

        resultRiskBadge.classList.add("medium");

    } else {

        resultRiskBadge.classList.add("low");
    }
}


// ==========================================
// 13. DISPLAY DETECTION REASONS
// ==========================================

function displayReasons(reasons) {

    reasonsList.replaceChildren();

    const findings = Array.isArray(reasons) ? reasons : [];

    if (findings.length === 0) {

        const item = document.createElement("li");

        item.textContent =
            "No obvious warning indicators were found.";

        reasonsList.appendChild(item);

        return;
    }

    findings.forEach(reason => {

        const item = document.createElement("li");

        item.textContent = reason;

        item.style.marginBottom = "8px";

        reasonsList.appendChild(item);
    });
}


// ==========================================
// 14. WEBSITE LEGITIMACY DETAILS
// ==========================================

function displaySecurityDetails(result, ruleScore) {

    let panel = document.getElementById(
        "securityDetailsPanel"
    );

    if (!panel) {

        panel = document.createElement("div");

        panel.id = "securityDetailsPanel";
        panel.className = "scan-details";

        resultSection.appendChild(panel);
    }

    panel.hidden = false;
    panel.replaceChildren();

    const heading = document.createElement("h3");

    heading.textContent =
        "Website Legitimacy Assessment";

    panel.appendChild(heading);

    function addRow(label, value) {

        const row = document.createElement("div");
        row.className = "detail-row";

        const labelElement = document.createElement("span");
        labelElement.textContent = label;

        const valueElement = document.createElement("strong");
        valueElement.textContent = value;

        row.append(labelElement, valueElement);

        panel.appendChild(row);
    }

    addRow(
        "Website Assessment",
        result.assessment || result.status || "Unknown"
    );

    addRow(
        "Rule-Based Risk Score",
        ruleScore + "/100"
    );

    addRow(
        "ML Phishing Probability",
        Number(result.ml_risk_score || 0).toFixed(2) + "%"
    );

    const disclaimer = document.createElement("p");

    disclaimer.textContent =
        "Automated estimates cannot guarantee that a website is safe.";

    disclaimer.style.marginTop = "16px";
    disclaimer.style.color = "#91a4bf";
    disclaimer.style.fontSize = "12px";

    panel.appendChild(disclaimer);
}


// ==========================================
// 15. DATABASE STATISTICS
// ==========================================

async function updateStatistics() {

    try {

        const response = await fetch("/api/statistics");

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error("Unable to load statistics.");
        }

        totalScans.textContent =
            data.statistics.total ?? 0;

        threatCount.textContent =
            data.statistics.threats ?? 0;

        safeCount.textContent =
            data.statistics.safe ?? 0;

    } catch (error) {

        console.error("Statistics error:", error);
    }
}


// ==========================================
// 16. SCAN HISTORY
// ==========================================

async function loadHistory() {

    try {

        const response = await fetch("/api/history");

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error("Unable to load scan history.");
        }

        historyBody.replaceChildren();

        if (!data.history || data.history.length === 0) {

            showEmptyHistory();

            return;
        }

        data.history.forEach(scan => {

            const row = document.createElement("tr");

            const urlCell = document.createElement("td");

            const target = scan.url || "--";

            urlCell.textContent =
                target.length > 42
                    ? target.substring(0, 42) + "..."
                    : target;

            urlCell.title = target;

            const typeCell = document.createElement("td");

            typeCell.textContent = "URL";

            const resultCell = document.createElement("td");

            resultCell.textContent =
                scan.status || "Unknown";

            resultCell.className =
                scan.risk_level === "Low"
                    ? "result-safe"
                    : "result-threat";

            const riskCell = document.createElement("td");

            riskCell.textContent =
                scan.risk_level || "Unknown";

            riskCell.className =
                "risk-level-cell " +
                String(scan.risk_level || "").toLowerCase();

            const timeCell = document.createElement("td");

            timeCell.textContent =
                scan.scanned_at || "--";

            row.append(
                urlCell,
                typeCell,
                resultCell,
                riskCell,
                timeCell
            );

            historyBody.appendChild(row);
        });

    } catch (error) {

        console.error("History error:", error);
    }
}


// ==========================================
// 17. EMPTY HISTORY
// ==========================================

function showEmptyHistory() {

    historyBody.replaceChildren();

    const row = document.createElement("tr");

    const cell = document.createElement("td");

    cell.colSpan = 5;
    cell.className = "empty-state";

    cell.textContent =
        "No scan activity yet. Start your first URL scan.";

    row.appendChild(cell);

    historyBody.appendChild(row);
}


// ==========================================
// 18. SECURITY ANALYTICS
// ==========================================

async function loadAnalytics() {

    try {

        const response = await fetch("/api/analytics");

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error("Unable to load analytics.");
        }

        createRiskChart(
            data.analytics.risk_distribution
        );

        createActivityChart(
            data.analytics.daily_scans
        );

    } catch (error) {

        console.error("Analytics error:", error);
    }
}


// ==========================================
// 19. RISK DISTRIBUTION CHART
// ==========================================

function createRiskChart(distribution) {

    const canvas = document.getElementById("riskChart");

    if (!canvas || typeof Chart === "undefined") return;

    if (riskChart) {
        riskChart.destroy();
    }

    riskChart = new Chart(canvas, {

        type: "doughnut",

        data: {

            labels: [
                "Low Risk",
                "Medium Risk",
                "High Risk"
            ],

            datasets: [{

                data: [
                    distribution.Low || 0,
                    distribution.Medium || 0,
                    distribution.High || 0
                ],

                backgroundColor: [
                    "#35d99a",
                    "#f5c76a",
                    "#ff6678"
                ],

                borderColor: "#111f35",
                borderWidth: 4,
                hoverOffset: 8
            }]
        },

        options: {

            responsive: true,
            maintainAspectRatio: false,
            cutout: "68%",

            plugins: {

                legend: {

                    position: "bottom",

                    labels: {

                        color: "#b5c6dd",
                        padding: 18,
                        usePointStyle: true,
                        pointStyle: "circle",

                        font: {
                            family: "Inter",
                            size: 10
                        }
                    }
                }
            }
        }
    });
}


// ==========================================
// 20. DAILY ACTIVITY CHART
// ==========================================

function createActivityChart(dailyScans) {

    const canvas = document.getElementById("activityChart");

    if (!canvas || typeof Chart === "undefined") return;

    if (activityChart) {
        activityChart.destroy();
    }

    const labels = [];
    const values = [];
    const scanMap = {};

    dailyScans.forEach(item => {

        scanMap[item.date] = item.total;

    });

    for (let i = 6; i >= 0; i--) {

        const date = new Date();

        date.setDate(date.getDate() - i);

        const dateKey = [
            date.getFullYear(),
            String(date.getMonth() + 1).padStart(2, "0"),
            String(date.getDate()).padStart(2, "0")
        ].join("-");

        labels.push(
            date.toLocaleDateString("en-IN", {
                day: "2-digit",
                month: "short"
            })
        );

        values.push(scanMap[dateKey] || 0);
    }

    activityChart = new Chart(canvas, {

        type: "line",

        data: {

            labels,

            datasets: [{

                label: "URL Scans",

                data: values,

                borderColor: "#20d5e5",

                backgroundColor: "rgba(32,213,229,0.10)",

                fill: true,
                tension: 0.38,
                pointRadius: 4,
                pointHoverRadius: 6,
                pointBackgroundColor: "#20d5e5",
                pointBorderColor: "#101d32",
                pointBorderWidth: 2
            }]
        },

        options: {

            responsive: true,
            maintainAspectRatio: false,

            plugins: {

                legend: {

                    labels: {

                        color: "#b5c6dd",

                        font: {
                            family: "Inter",
                            size: 10
                        }
                    }
                }
            },

            scales: {

                x: {

                    ticks: {
                        color: "#91a4bf"
                    },

                    grid: {
                        color: "rgba(145,164,191,0.07)"
                    }
                },

                y: {

                    beginAtZero: true,

                    ticks: {
                        color: "#91a4bf",
                        precision: 0
                    },

                    grid: {
                        color: "rgba(145,164,191,0.07)"
                    }
                }
            }
        }
    });
}


// ==========================================
// 21. SIDEBAR NAVIGATION
// ==========================================

const navLinks = document.querySelectorAll(".nav-link");

navLinks.forEach(link => {

    link.addEventListener("click", () => {

        navLinks.forEach(item => {
            item.classList.remove("active");
        });

        link.classList.add("active");
    });
});


// ==========================================
// 22. INITIALIZE DASHBOARD
// ==========================================

document.addEventListener("DOMContentLoaded", () => {

    updateStatistics();

    loadHistory();

    loadAnalytics();

    console.log(
        "PhishGuard URL and Email Detection Dashboard Initialized"
    );
});
