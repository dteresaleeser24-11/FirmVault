# FirmVault — IoT Firmware Security Analysis Platform

**A web-based platform for automated IoT firmware security analysis and evidence-based vulnerability assessment.**

[**Launch FirmVault — Live Demo**](https://firmvault-dxu2.onrender.com)

## About the Project

FirmVault is a cybersecurity project designed to analyze IoT firmware files and identify potential security risks. It helps users examine firmware components, detect exposed secrets, and identify potential vulnerabilities using the National Vulnerability Database (NVD).

## Key Features

- Firmware file upload and analysis
- Firmware archive and file extraction
- Firmware signature detection
- Software component identification
- Exposed secret detection
- NVD-based vulnerability assessment
- SHA-256 file integrity hashing
- Risk and severity assessment
- PDF security report generation

## Technology Stack

- **Backend:** Python, Flask
- **Frontend:** HTML, CSS, JavaScript
- **Security Analysis:** Nmap-related research, firmware signatures, component detection
- **Vulnerability Database:** NIST National Vulnerability Database (NVD)
- **Reporting:** ReportLab
- **Deployment:** Render
- **Version Control:** Git and GitHub

## Project Structure

```text
FirmVault/
├── app.py
├── firmware_analyzer.py
├── firmware_signature_scanner.py
├── component_detector.py
├── secret_detector.py
├── vulnerability_matcher.py
├── requirements.txt
├── templates/
│   ├── home.html
│   └── index.html
├── static/
│   ├── css/
│   └── js/
└── README.md
```

## Live Demo

https://firmvault-dxu2.onrender.com

*Note: The free hosting service may take some time to wake up after inactivity.*

## Running Locally

1. Clone the repository:

```bash
git clone https://github.com/dteresaleeser24-11/FirmVault.git
cd FirmVault
```

2. Create a virtual environment:

```bash
python -m venv venv
```

3. Activate it on Windows:

```bash
venv\Scripts\activate
```

4. Install dependencies:

```bash
pip install -r requirements.txt
```

5. Start the application:

```bash
python app.py
```

6. Open `http://127.0.0.1:5000` in your browser.

## Project Objective

The objective of FirmVault is to support IoT firmware security assessment through automated analysis, component identification, vulnerability intelligence, and evidence-based reporting.

## Disclaimer

FirmVault is an academic cybersecurity project intended for authorized defensive security research and educational purposes. Vulnerability matches should be verified against the actual firmware and its configuration before drawing security conclusions.

## Author

**Teresa Leeser Dake**

M.Sc. Cyber Security & Law  
Marwadi University
