# Automated Phishing Detection System

## Project Overview
The Automated Phishing Detection System parses email files, extracts URLs, and analyzes each URL to detect potential phishing threats. The system uses a combination of blacklist checks and URL reachability tests to identify suspicious links. This project demonstrates basic email security automation and URL threat detection.

## 🧠 How It Works
1. The **email_parser.py** file extracts all links from a sample email.
2. The **url_checker.py** script tests the URLs to see if they respond safely.
3. The **main.py** script ties it all together and shows the results.

## Folder Structure
Automated_Phishing_Detection/ 
src/ #Python scripts
--main.py
--email_parser.py
--url_checker.py
samples/ #Sample email files
--sample_emails/
results.csv #Output CSV after analysis 
README.md
requirements.txt
.gitignore
notebooks/ #Jupyter Notebooks
--Automated_Phishing_Detection_demo.ipynb

## Installation
1. Make sure Python 3.10+ is installed.
2. Install project dependencies:
```bash
pip install -r requirements.txt

## Dependencies 
-- requests, pandas, beautifulsoup4, matplotlib

## Run the main script 
python src/main.py --samples samples/sample_emails --out results.csv

## 🚀 Features
- Parses email text files to extract URLs  
- Checks each URL for safety  
- Displays whether links are safe or suspicious  

## Additional Notes:
Demo notebook included in notebook/
All sample emails are safe for testing. 