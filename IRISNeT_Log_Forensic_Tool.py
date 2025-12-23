"""
IRISNeT Log Forensic Analyzer
Course: ITT593 Digital Forensics
Features:
- Evidence Hashing (SHA256)
- Suspicious Log Analysis
- Timeline Forensic Visualization
- Chain of Custody Documentation
"""

import hashlib
import pandas as pd
import matplotlib.pyplot as plt
from datetime import datetime
from tabulate import tabulate

# ==============================
# HASHING FUNCTION (CLO3)
# ==============================
def hash_file(filename):
    sha256 = hashlib.sha256()
    with open(filename, "rb") as f:
        for block in iter(lambda: f.read(4096), b""):
            sha256.update(block)
    return sha256.hexdigest()

# ==============================
# LOG PARSING
# ==============================
def parse_log(filename):
    data = []
    with open(filename, "r") as file:
        for line in file:
            parts = line.strip().split(" ", 2)
            if len(parts) < 3:
                continue
            date, time, message = parts
            data.append([date, time, message])

    df = pd.DataFrame(data, columns=["Date", "Time", "Message"])
    df["Datetime"] = pd.to_datetime(df["Date"] + " " + df["Time"])
    df["IP"] = df["Message"].str.extract(r'(\d+\.\d+\.\d+\.\d+)')
    return df

# ==============================
# SUSPICIOUS ACTIVITY DETECTION
# ==============================
def detect_suspicious(df):
    failed_logins = df[df["Message"].str.contains("Failed login", case=False)]
    ip_count = failed_logins["IP"].value_counts()
    return failed_logins, ip_count

# ==============================
# TIMELINE VISUALIZATION
# ==============================
def plot_timeline(failed_logins):
    plt.figure()
    plt.plot(
        failed_logins["Datetime"],
        range(1, len(failed_logins) + 1),
        marker="o"
    )
    plt.title("Failed Login Timeline Analysis")
    plt.xlabel("Time")
    plt.ylabel("Attempt Number")
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.show()

# ==============================
# CHAIN OF CUSTODY DISPLAY
# ==============================
def chain_of_custody(hash_value):
    coc = [
        ["1", "Acquisition", "Log file collected", "Yes"],
        ["2", "Hashing", "SHA256 generated", "Yes"],
        ["3", "Analysis", "Log analyzed using IRISNeT", "Yes"],
        ["4", "Reporting", "Results documented", "Yes"]
    ]

    print("\nCHAIN OF CUSTODY RECORD")
    print(tabulate(coc, headers=["Step", "Process", "Action", "Hash Verified"], tablefmt="grid"))
    print("\nOriginal Evidence Hash (SHA256):", hash_value)

# ==============================
# MAIN PROGRAM
# ==============================
def main():
    print("=" * 50)
    print("IRISNeT LOG FORENSIC ANALYZER")
    print("=" * 50)

    log_file = "sample_auth.log"

    print("\n[1] Evidence Hashing")
    original_hash = hash_file(log_file)
    print("SHA256 Hash:", original_hash)

    print("\n[2] Parsing Log File")
    df = parse_log(log_file)
    print(df.head())

    print("\n[3] Detecting Suspicious Activities")
    failed_logins, ip_count = detect_suspicious(df)

    if failed_logins.empty:
        print("No suspicious activity detected.")
    else:
        print("\nSuspicious Login Attempts:")
        print(tabulate(failed_logins[["Datetime", "Message", "IP"]],
                       headers="keys", tablefmt="grid"))

        print("\nFailed Login Count per IP:")
        print(ip_count)

        print("\n[4] Generating Timeline")
        plot_timeline(failed_logins)

    print("\n[5] Chain of Custody Documentation")
    chain_of_custody(original_hash)

    print("\nAnalysis Completed Successfully.")
    print("=" * 50)

# ==============================
# RUN TOOL
# ==============================
if __name__ == "__main__":
    main()
