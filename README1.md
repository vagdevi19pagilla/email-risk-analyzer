# Email Risk Analyzer

A Python-based cybersecurity project that scans email content and identifies suspicious patterns such as urgent requests, unknown links, and prompts for sensitive information.

## Features
- Detects phishing-style urgent language
- Identifies requests for passwords, OTPs, and banking details
- Extracts and analyzes URLs
- Flags suspicious domains
- Classifies messages as Low, Medium, or High Risk

## Technologies Used
- Python
- Regular Expressions (`re` module)

## Example Output
Risk Level: HIGH RISK

Reasons:
1. Contains urgent phrase: 'urgent'
2. Requests sensitive information: 'password'
3. Contains 1 link: http://fake-login.xyz

## Author
Your Name