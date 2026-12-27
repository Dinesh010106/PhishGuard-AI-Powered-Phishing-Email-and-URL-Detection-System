# 🛡️ PhishGuard – URL & Email Phishing Detection System

PhishGuard is a cybersecurity web application designed to identify potential phishing threats in URLs and email messages using Machine Learning and rule-based analysis.

The application provides a simple SOC-style dashboard where users can analyze suspicious URLs, inspect email content, and understand potential security risks.

## 🚀 Features

### 1. URL Phishing Detection
- Analyze suspicious website URLs.
- Identify suspicious URL patterns.
- Check HTTPS usage.
- Detect IP-based URLs.
- Identify URL shorteners.
- Examine suspicious keywords and URL structures.

### 2. Machine Learning Analysis
- Predict potential phishing URLs using a trained ML model.
- Calculate phishing risk scores.
- Display risk levels: Low, Medium, and High.

### 3. Email Security Scanner
- Analyze sender email addresses.
- Examine email subjects and message content.
- Identify suspicious phishing-related keywords.
- Extract links from email messages.
- Highlight potential warning indicators.

### 4. Security Dashboard
- Display URL scan results.
- Show risk scores and risk levels.
- Display detected warning indicators.
- View recent URL scan history.
- Monitor scan statistics and analytics.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web framework |
| Scikit-learn | Machine Learning |
| Pandas | Data processing |
| NumPy | Numerical operations |
| SQLite | Database |
| HTML | Web structure |
| CSS | Dashboard styling |
| JavaScript | Frontend functionality |
| Chart.js | Analytics visualization |

## 📂 Project Structure

```text
PhishGuard/
│
├── app.py
├── train_model.py
├── requirements.txt
│
├── detector/
│   ├── url_detector.py
│   ├── ml_detector.py
│   ├── legitimacy_checker.py
│   └── email_detector.py
│
├── models/
│   └── phishing_model.pkl
│
├── dataset/
│
├── database/
│   ├── db.py
│   └── phishguard.db
│
├── templates/
│   └── index.html
│
├── static/
│   ├── style.css
│   └── script.js
│
└── README.md
```

## ⚙️ Installation and Setup

### Step 1: Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/PhishGuard.git
```

### Step 2: Open the Project

```bash
cd PhishGuard
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate Virtual Environment

Windows:

```bash
.venv\Scripts\activate
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Run the Application

```bash
python app.py
```

### Step 7: Open in Browser

```text
http://127.0.0.1:5000
```

## 🔍 How It Works

1. Enter a website URL or select the Email Scanner.
2. Submit the URL or email details for analysis.
3. The detection engine examines the provided input.
4. The ML model predicts potential phishing URLs.
5. The application calculates and displays a risk score.
6. Review the security findings on the dashboard.

## 📊 Risk Classification

| Risk Level | Meaning |
|---|---|
| Low | No obvious warning indicators detected |
| Medium | Suspicious indicators detected |
| High | Multiple or significant phishing indicators detected |

## 🔐 Security Disclaimer

PhishGuard is an educational cybersecurity project. Its results are based on machine-learning predictions and rule-based checks.

A low-risk result does not guarantee that a URL or email is safe. The application does not currently perform complete sender authentication, SPF/DKIM/DMARC verification, or comprehensive threat-intelligence checks.

Always verify suspicious messages and links before interacting with them.

## 👨‍💻 Developer

**Dinesh T**

B.Tech – Information Technology

GitHub: https://github.com/Dinesh010106

LinkedIn: https://linkedin.com/in/dinesh0101/

---

⭐ If you find this project useful, consider giving it a star!
