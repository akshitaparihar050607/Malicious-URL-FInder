# Malicious URL Finder

### Cyber Threat Intelligence and Malicious URL Detection Platform


\<p align="center">   \<img src="docs/images/landing-page.png" alt="Malicious URL Finder landing page" width="100%"> \</p>

## Overview

Malicious URL Finder is a cybersecurity platform designed to identify malicious URLs, analyse threat intelligence data, and visualise the geographical distribution of malicious URL activity across the world.

The platform combines threat intelligence datasets, data processing pipelines, URL analysis, and interactive visualisations to make cybersecurity insights more accessible.

## Key Features

- **Malicious URL Detection:** Identify potentially malicious URLs using threat intelligence data.
- **Global Threat Visualisation:** Explore the geographical distribution of malicious URL activity through an interactive world map.
- **Country-wise Analytics:** Visualise malicious URL counts across different countries.
- **Threat Intelligence Integration:** Process data from external threat intelligence sources.
- **Interactive Dashboard:** Explore cybersecurity insights through a centralised interface.

## Tech Stack

| Category        | Technologies                 |
| --------------- | ---------------------------- |
| Frontend        | React, HTML, CSS, JavaScript |
| Backend         | Python, FastAPI              |
| Database        | MySQL                        |
| Data Processing | Python, ETL                  |
| Data Sources    | URLhaus, OpenPhish           |
| Version Control | Git, GitHub                  |

## Project Architecture

The platform follows a modular architecture consisting of:

1. **Data Collection:** Collecting malicious URL intelligence from external sources.
2. **ETL Pipeline:** Extracting, transforming, and preparing threat intelligence data.
3. **Database Layer:** Storing structured threat intelligence records using MySQL.
4. **Backend:** Providing API endpoints and application logic using FastAPI.
5. **Frontend:** Presenting threat information through an interactive React dashboard.

## Data Sources

- [URLhaus](https://urlhaus.abuse.ch/) – Malware URL intelligence.
- [OpenPhish](https://openphish.com/) – Phishing intelligence feeds.

Dataset usage and attribution are subject to the respective providers' terms.

## Getting Started

The project is currently under development and has not yet been deployed.

Requirements:

- Python
- Node.js and npm
- MySQL

Detailed installation and configuration instructions will be added as the project setup is documented.

## Future Enhancements

- Improve malicious URL classification and analysis.
- Expand global threat intelligence visualisations.
- Integrate additional threat intelligence sources.
- Enhance dashboard analytics and reporting.
- Deploy the platform for public access.

## Developer

Developed as a cybersecurity and threat intelligence project.

**Status:** Under Development
