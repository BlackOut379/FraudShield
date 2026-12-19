# 🛡️ FraudShield
### AI-Based Financial Fraud Detection and Transaction Monitoring System (Personal Security Edition)

**Srujan 2026 Mega Hackathon — Problem Statement PS07**  
**Team:** The AIvengers

---

## 📌 Overview
**FraudShield** is a consumer-focused personal financial security web application designed to evaluate payment risk *before* a transaction is confirmed. Sitting as an intelligent pre-payment safety layer between a user's payment intent and confirmation, FraudShield combines **single-device binding**, a **rotating 6-digit Safe Code**, **personal safe-spend controls**, and a **real-time statistical AI risk engine (`0–100`)** to protect users against compromised credentials and unauthorized transfers.

> **Prototype Disclaimer:** Payment execution in this local prototype is simulated (`SIMULATED_SUCCESS` / `BLOCKED`)—no real money moves. Browser-level device identifiers and local Safe Codes serve as prototype demonstrations rather than hardware-backed authentication or production banking rails.

---

## ✨ Key Features

### 1. Three-Way Adaptive Risk Protection (`0–100` Score)
Every incoming payment intent is scored in real time and routed to a proportionate security action:
* **LOW RISK (`0 – 30`) → Allow:** Routine payments matching established user behavior proceed immediately with zero extra friction.
* **MEDIUM RISK (`31 – 70`) → Verify (Safe Code Hold):** Payment is paused until the user enters the live **6-digit rotating Safe Code** generated on their bound primary device.
* **HIGH RISK (`71 – 100`) → Auto-Block:** Anomalous high-risk transfers or unrecognized-device attempts are automatically blocked before confirmation, updating **Fraud Prevented (`₹`)** statistics.

### 2. AI & Statistical Risk Engine
* **Method:** Unsupervised Multi-Factor Z-Score Anomaly Detection + Online Behavioral Baseline Learning.
* **Signals Evaluated:**
  * **Device Identity (`+35 pts`, forces score `≥ 85`):** Detects requests from an unrecognized second device.
  * **Spending History Deviation (`+34 / +18 pts`):** Compares payment amount against the user's rolling average (`≥ 8×` or `≥ 3×` baseline).
  * **NumPy Multi-Factor Z-Score Outlier (`+14 to +28 pts`):** Flags multi-dimensional deviations (`> 3.2σ`) across amount, time, city, and velocity simultaneously.
  * **Unusual Activity Hour (`+22 pts`):** Flags late-night transactions (`11:00 PM – 5:00 AM`).
  * **Location / City Shift (`+20 pts`) & Velocity Burst (`+20 pts`):** Flags unfamiliar locations and rapid consecutive transfers (`≥ 3` in 5 minutes).
  * **Personal Safe Limit Breach (`+16 pts`) & First-Time Recipient (`+10 pts`):** Protects against boundary breaches and unknown recipients.
  * **Medical / Hospital Emergency Trust Credit (`-30 pts`):** Recognizes verified medical/hospital merchants (`MCC` / keyword policy) to downgrade hard blocks into **Safe Code Verification**, ensuring genuine emergencies are never locked out.

### 3. User-Controlled Personal Security Vault
* **Device Binding:** Links the user account to a designated primary device (`PHONE-IN-9941-PRIMARY`) and blocks unrecognized devices.
* **Rotating 6-Digit Safe Code:** Live time-bound verification code with countdown timer.
* **Personal Safe Spend Limit (`₹0 – ₹25,000`):** Interactive threshold slider stored in SQLite.
* **Emergency Freeze:** Instant 1-tap lockdown to restrict payment activity immediately.
* **Live Security Telemetry:** Tracks **Fraud Prevented (`₹`)**, **Total Alerts**, **AI Risk History**, and **Transaction History**.

---

## 🛠️ Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend & APIs** | Python 3, Flask, JSON REST APIs |
| **AI & Numerical Processing** | NumPy, Python `math` & `statistics` |
| **Database** | SQLite (`fraudshield.db` auto-initialized on startup) |
| **Security Logic** | HMAC-SHA1 Rotating 6-Digit Safe Code, Device ID Verification |
| **Frontend UI** | HTML5, CSS3 (Tailwind CSS), Vanilla JavaScript |

---

## 📂 Project Structure

```text
fraudshield/
├── app.py                  # Flask backend, SQLite initialization, AI risk engine & REST APIs
├── requirements.txt        # Python dependencies (flask, numpy)
├── templates/
│   └── index.html          # Mobile-first personal security dashboard UI
└── docs/
    └── FraudShield_Presentation.pdf   # Srujan 2026 pitch deck
```

---

## 🚀 Local Setup & Run Instructions

1. **Clone the repository:**
   ```bash
   git clone <your-repo-url>
   cd fraudshield
   ```

2. **Install dependencies:**
   ```bash
   pip install flask numpy
   ```

3. **Run the application:**
   ```bash
   python app.py
   ```

4. **Open in browser:**
   * Local Laptop: `http://127.0.0.1:5000`
   * Mobile Browser (same Wi-Fi): `http://<YOUR_LOCAL_IP>:5000`

---

## 🧪 Demo Scenarios Included
1. **Low Risk (`30/100`):** `₹100` normal daytime payment → Instant `SIMULATED_SUCCESS`.
2. **Medium Risk / Hospital Emergency (`70/100`):** `₹50,000` payment to *Icon Hospital* → Medical trust credit (`-30 pts`) downgrades block to `REQUIRES_VERIFICATION` via 6-digit Safe Code.
3. **High Risk (`84/100`):** `₹15,000` anomalous transfer → Automatically `BLOCKED` and logged in Fraud Prevented statistics.
4. **Second-Device Lockout & Emergency Freeze:** Toggle unrecognized device or activate instant account lockdown.

---

## 🗺️ Future Roadmap (Post-Hackathon)
* **Phase 1 — Native Android Application:** Upgrade from browser device identifiers to hardware-backed Android Keystore authentication.
* **Phase 2 — Sponsor Bank / NPCI TPAP Integration:** Integrate pre-authorization risk checks with an authorized PSP sponsor bank before UPI PIN confirmation.
* **Phase 3 — Real-Time Push Alerts & Continuous Learning:** Add instant mobile push notifications and adaptive behavioral model updates.

---

## 🤖 AI-Use & Implementation Disclosure
* **In-App AI Method:** Python + NumPy multi-dimensional Z-score anomaly detection and online behavioral profiling are implemented inside `app.py` to compute real-time `0–100` risk scores.
* **Development Assistance:** ChatGPT and Google Gemini were used during the hackathon for code structuring, debugging guidance, documentation formatting, and presentation slide visuals.
* **Team Verification:** All core application logic, scoring weights, UI workflows, and prototype tests were built, reviewed, and verified by **Team The AIvengers**, who remain fully responsible for the final implementation.
