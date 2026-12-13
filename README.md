# File Integrity Monitoring Tool

## Project Overview
A beginner-friendly cybersecurity project built using Python.
It monitors files and detects changes by comparing SHA-256 hashes.

## Features
- Creates a baseline of file hashes
- Detects new files
- Detects modified files
- Detects deleted files
- Records scan timestamps
- Saves scan history in a report

## Technologies Used
- Python 3
- SHA-256 hashing
- JSON
- Kali Linux

## How to Run
1. Place test files inside the monitored_files folder.
2. Run: python3 monitor.py
3. The first run creates the baseline.
4. Run it again to detect file changes.
5. Check security_report.txt for scan results.

## Limitations
- Scans run only when the program is executed manually.
- The detection timestamp records when a change is noticed, not the exact time it occurred.
- The baseline file is not protected against unauthorized changes.

## Author
Joenit J
