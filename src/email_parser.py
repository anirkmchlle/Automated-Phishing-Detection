"""
email_parser.py
Functions to parse email content and extract URLs and metadata.
"""

import re
from bs4 import BeautifulSoup
from email import policy
from email.parser import BytesParser
from typing import List, Dict, Tuple
import pathlib

URL_REGEX = re.compile(r"https?://[^\s'\"<>)+]+")

def extract_urls_from_text(text: str) -> List[str]:
    """Extract URLs from a plain-text string using regex."""
    if not text:
        return []
    return URL_REGEX.findall(text)

def extract_urls_from_html(html: str) -> List[str]:
    """Extract URLs from an HTML string using BeautifulSoup."""
    if not html:
        return []
    urls = []
    soup = BeautifulSoup(html, "html.parser")
    for a in soup.find_all("a", href=True):
        urls.append(a["href"])
    for tag in soup.find_all(src=True):
        urls.append(tag["src"])
    urls += URL_REGEX.findall(soup.get_text(" ", strip=True))
    return urls

def parse_email_file(path: pathlib.Path) -> Tuple[Dict, List[str]]:
    """Parse an email file and extract metadata and URLs."""
    meta = {"filename": str(path.name), "subject": None, "from": None, "to": None}
    urls = []

    try:
        raw = path.read_bytes()
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        meta["subject"] = msg.get("subject")
        meta["from"] = msg.get("from")
        meta["to"] = msg.get("to")

        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                try:
                    payload = part.get_content()
                except Exception:
                    payload = part.get_payload(decode=True)
                    if isinstance(payload, bytes):
                        payload = payload.decode(errors="ignore")

                if ctype == "text/plain":
                    urls += extract_urls_from_text(str(payload))
                elif ctype == "text/html":
                    urls += extract_urls_from_html(str(payload))
        else:
            payload = msg.get_payload(decode=True)
            if isinstance(payload, bytes):
                payload = payload.decode(errors="ignore")
            urls += extract_urls_from_text(str(payload))
            urls += extract_urls_from_html(str(payload))
    except Exception:
        text = path.read_text(encoding="utf-8", errors="ignore")
        urls += extract_urls_from_text(text)
        meta["subject"] = meta["subject"] or path.stem

    cleaned = []
    for u in urls:
        u = u.strip().strip("()<>\"'.,;:")
        if u and u not in cleaned:
            cleaned.append(u)
    return meta, cleaned