"""Safer argument-list pattern for the static shell check."""
import subprocess

def run_report(report_path):
    return subprocess.run(["report", "--input", report_path], shell=False, check=True)
