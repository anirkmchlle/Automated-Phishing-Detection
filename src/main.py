# src/main.py
"""
main.py
Entry point for the Automated Phishing Detection tool.
Usage:
    python src/main.py --samples ../samples/sample_emails --out results.csv
"""

import argparse
import pathlib
import csv
from email_parser import parse_email_file
from url_checker import assess_url

def analyze_folder(samples_dir: pathlib.Path, out_file: pathlib.Path):
    samples = list(samples_dir.glob("*"))
    if not samples:
        print(f"[!] No files found in {samples_dir}")
        return

    rows = []
    for file in samples:
        if file.is_dir():
            continue
        print(f"[+] Parsing {file.name}")
        meta, urls = parse_email_file(file)
        if not urls:
            rows.append({
                "email_file": meta["filename"],
                "subject": meta.get("subject", ""),
                "from": meta.get("from", ""),
                "to": meta.get("to", ""),
                "url": "",
                "domain": "",
                "blacklisted": False,
                "reachability": "",
                "virustotal": ""
            })
            continue
        for u in urls:
            result = assess_url(u)
            rows.append({
                "email_file": meta["filename"],
                "subject": meta.get("subject", ""),
                "from": meta.get("from", ""),
                "to": meta.get("to", ""),
                "url": result["url"],
                "domain": result["domain"],
                "blacklisted": result["blacklisted"],
                "reachability": result["reachability"],
                "virustotal": result["virustotal"]
            })

    # write CSV
    fieldnames = ["email_file", "subject", "from", "to", "url", "domain", "blacklisted", "reachability", "virustotal"]
    with open(out_file, "w", newline="", encoding="utf-8") as csvf:
        writer = csv.DictWriter(csvf, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow(r)

    print(f"[+] Analysis complete. Results saved to {out_file}")
    # print quick summary
    total_urls = sum(1 for r in rows if r["url"])
    suspicious = [r for r in rows if r["blacklisted"] or (r["reachability"] != "Safe" and r["url"])]
    print(f"Total emails processed: {len(set(r['email_file'] for r in rows))}")
    print(f"Total URLs found: {total_urls}")
    print(f"Suspicious or problematic URLs: {len(suspicious)}")

def main():
    parser = argparse.ArgumentParser(description="Automated Phishing Detection - folder analyzer")
    parser.add_argument("--samples", "-s", type=str, default="../samples/sample_emails", help="Path to sample emails folder")
    parser.add_argument("--out", "-o", type=str, default="results.csv", help="CSV output file path")
    args = parser.parse_args()

    samples_dir = pathlib.Path(args.samples).resolve()
    out_file = pathlib.Path(args.out).resolve()

    if not samples_dir.exists():
        print(f"[!] Samples folder does not exist: {samples_dir}")
        return

    analyze_folder(samples_dir, out_file)

if __name__ == "__main__":
    main()
