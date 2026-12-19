# 🛡️ FraudShield

### AI-Powered Personal Financial Security & Fraud Detection

<p align="center">
  <strong>Protecting Digital Payments Through Intelligent Risk Assessment</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Project-Srujan%202026-blue" />
  <img src="https://img.shields.io/badge/Track-AI%20%26%20Cybersecurity-purple" />
  <img src="https://img.shields.io/badge/Backend-Python%20%7C%20Flask-green" />
  <img src="https://img.shields.io/badge/Database-SQLite-orange" />
</p>

---

## 📌 About The Project

**FraudShield** is a consumer-focused financial security web application designed to help users identify potentially suspicious digital payment activity.

It provides transaction risk assessment, security alerts, transaction history, device-related protection controls, and personal spending limits through a unified dashboard.

The goal is to give individuals an additional layer of awareness and protection when dealing with digital payments.

> **Hackathon:** Srujan 2026  
> **Track:** T1 – AI, Cybersecurity & Digital Trust  
> **Problem Statement:** PS07

---

## 🚀 Key Features

- 🔐 **User Authentication** – Account registration, login and logout.
- 🤖 **AI-Based Risk Assessment** – Evaluates transaction details and assigns risk levels using the implemented risk-analysis logic.
- 📊 **Risk History** – Reviews previous transaction risk assessments.
- 💳 **Transaction Monitoring** – Maintains transaction records associated with the signed-in account.
- 🚨 **Fraud Alerts** – Highlights potentially suspicious payment activity.
- 💰 **Personal Spend Limit** – Configurable spending threshold.
- 🛑 **Emergency Freeze** – In-app control to represent pausing payment activity.
- 📱 **Device Protection** – Registered-device concept and time-limited safe-code functionality.
- 📈 **Security Dashboard** – Displays protection status and transaction statistics.

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| SQLite | Database |
| NumPy | Numerical processing |
| HTML5 | Webpage structure |
| CSS3 | User interface styling |
| JavaScript | Frontend functionality |
| Git & GitHub | Version control |

---

## 🏗️ System Architecture

```text
             USER
               |
               v
        FRAUDSHIELD WEB UI
          HTML / CSS / JS
               |
               v
          FLASK BACKEND
               |
       +-------+--------+
       |       |        |
       v       v        v
   AUTHENT.  RISK     PAYMENT
   MODULE    ENGINE   LOGIC
       |       |        |
       +-------+--------+
               |
               v
          SQLITE DATABASE
               |
               v
        SECURITY DASHBOARD
       /       |          \
  HISTORY   ALERTS     RISK STATUS
```

---

## ⚙️ Installation & Setup

### Prerequisites

- Python 3.10+
- Git
- pip

### 1. Clone the Repository

```bash
git clone https://github.com/BlackOut379/FraudShield.git
```

### 2. Navigate to Project Directory

```bash
cd FraudShield
```

### 3. Create Virtual Environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Run Application

```bash
python app.py
```

### 6. Open in Browser

```text
http://127.0.0.1:5000
```

---

## 🔄 How FraudShield Works

1. The user logs in to their FraudShield account.
2. Transaction details are submitted to the application.
3. The backend evaluates transaction information using its risk-analysis logic.
4. A risk level is generated.
5. The application records the relevant transaction activity.
6. The dashboard displays transaction history, alerts and risk information.

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/auth/me` | Check authentication |
| POST | `/api/auth/register` | Register user |
| POST | `/api/auth/login` | User login |
| POST | `/api/auth/logout` | User logout |
| GET | `/api/dashboard` | Dashboard information |
| GET | `/api/transactions` | Transaction history |
| POST | `/api/safe-code` | Safe-code request |

Refer to `app.py` for implementation details and request formats.

---

## 📁 Project Structure

```text
FraudShield/
│
├── app.py
│
├── templates/
│   └── index.html
│
├── static/
│   └── ...
│
├── requirements.txt
├── .gitignore
└── README.md
```

---

## 🌐 Project Links

| Resource | Link |
|---|---|
| GitHub Repository | [FraudShield](https://github.com/BlackOut379/FraudShield) |
| Deployed Demo | [Open FraudShield](https://
