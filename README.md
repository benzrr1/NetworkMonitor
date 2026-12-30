NetworkMonitor

A simple network monitoring tool for Linux that I built to practice Python and defensive cybersecurity

It tracks TCP and UDP connections, identifies processes, checks remote IP addresses against an IOC watchlist and saves events to a JSONL file.

#Installation 

pip install -r requirements.txt

#Usage

python3 main.py

Add IP addresses you want to monitor to watchlist.json

Logs are saved to data.jsonl

#Limitations

The monitor checks connections every second, so short-lived connections may be missed. Some process information may require elevated permissions

#Technologies

Python, psutil, Linux, JSON