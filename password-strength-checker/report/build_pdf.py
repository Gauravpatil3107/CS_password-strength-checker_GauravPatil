"""Render report/submission_report.html into CS_PasswordStrengthChecker_GauravPatil.pdf via Edge."""

from __future__ import annotations

import os
import subprocess
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HTML_PATH = os.path.join(BASE_DIR, "report", "submission_report.html")
PDF_PATH = os.path.join(BASE_DIR, "CS_PasswordStrengthChecker_GauravPatil.pdf")

EDGE_PATHS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
]


def main() -> None:
    browser = next((p for p in EDGE_PATHS if os.path.exists(p)), None)
    if not browser:
        raise FileNotFoundError("Microsoft Edge or Google Chrome not found for PDF export.")

    html_uri = "file:///" + HTML_PATH.replace("\\", "/")
    with tempfile.TemporaryDirectory() as profile_dir:
        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            f"--user-data-dir={profile_dir}",
            "--no-pdf-header-footer",
            f"--print-to-pdf={PDF_PATH}",
            html_uri,
        ]
        subprocess.run(cmd, check=True)
    print(f"Generated PDF: {PDF_PATH} ({os.path.getsize(PDF_PATH)} bytes)")


if __name__ == "__main__":
    main()
