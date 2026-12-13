# Malicious URL Finder

### Cyber Threat Intelligence and Malicious URL Detection Platform

\<p align="center">   \<a href="[https://maliciousurlfinder.vercel.app/](https://maliciousurlfinder.vercel.app/)">     \<strong>🌐 View Live Website\</strong>   \</a> \</p>



## Overview

Malicious URL Finder is a cybersecurity platform designed to identify malicious URLs, analyse threat intelligence data, and visualise the geographical distribution of malicious URL activity across the world.

The platform integrates external threat intelligence feeds, data processing pipelines, a structured database, and interactive visualisations to make cybersecurity insights more accessible.

## Key Features

- **Malicious URL Detection:** Identify potentially malicious URLs using threat intelligence records.
- **Global Threat Map:** Explore the geographical distribution of malicious URL activity through an interactive world map.
- **Country-wise Analytics:** Visualise malicious URL counts across different countries.
- **Threat Intelligence Integration:** Process data from multiple external threat intelligence sources.
- **Interactive Dashboard:** Explore threat statistics and cybersecurity insights through a centralised interface.
- **Data Management:** Store and manage structured threat intelligence records.

## Tech Stack

| Category         | Technologies                  |
| ---------------- | ----------------------------- |
| Frontend         | React, JavaScript, HTML, CSS  |
| Backend          | Python, FastAPI               |
| Database         | TiDB Cloud (MySQL-compatible) |
| Data Processing  | Python, ETL                   |
| Data Sources     | URLhaus, OpenPhish            |
| Frontend Hosting | Vercel                        |
| Backend Hosting  | Render                        |
| Version Control  | Git, GitHub                   |

## System Architecture

The application follows a modular architecture:

1. **Data Collection:** Retrieves malicious URL intelligence from external sources.
2. **ETL Pipeline:** Extracts, transforms, and prepares threat intelligence data.
3. **Database Layer:** Stores structured threat intelligence records.
4. **Backend:** Provides API endpoints and application logic using FastAPI.
5. **Frontend:** Displays threat information through an interactive React dashboard.

### Deployment Architecture

- **Vercel:** Hosts the React frontend.
- **Render:** Hosts the FastAPI backend.
- **TiDB Cloud:** Provides the MySQL-compatible database.

## Data Sources

- [URLhaus](https://urlhaus.abuse.ch/) – Malware URL intelligence.
- [OpenPhish](https://openphish.com/) – Phishing intelligence feeds.

Dataset usage and attribution are subject to the respective providers' terms.

## Live Deployment

| Component        | URL                                                                         |
| ---------------- | --------------------------------------------------------------------------- |
| Live Application | [maliciousurlfinder.vercel.app](https://maliciousurlfinder.vercel.app/)     |
| Backend API      | [maliciousurlfinder.onrender.com](https://maliciousurlfinder.onrender.com/) |

## Getting Started

### Prerequisites

- Python
- Node.js and npm
- Access to a MySQL-compatible database

### Local Setup

**1. Clone the repository**

```bash
git clone https://github.com/akshitaparihar050607/Malicious-URL-FInder.git
cd Malicious-URL-FInder
```

**2. Set up the backend**

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Configure the required database connection and environment variables using your local environment configuration.

**3. Start the backend**

```bash
uvicorn main:app --reload
```

**4. Set up the frontend**

Open a new terminal:

```bash
cd frontend
npm install
npm run dev
```

The frontend development server and backend API can now be accessed locally.

## Future Enhancements

- Improve malicious URL classification and analysis.
- Expand global threat intelligence visualisations.
- Integrate additional threat intelligence sources.
- Enhance dashboard analytics and reporting.
- Introduce advanced threat detection mechanisms.

## Developer

Developed as a cybersecurity and threat intelligence project.

**Project Status:** Deployed and Live 🚀

---

\<p align="center">   \<strong>Malicious URL Finder\</strong>\<br>   Making cybersecurity intelligence more accessible. \</p>
