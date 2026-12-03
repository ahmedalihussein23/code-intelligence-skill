"""Deliberately risky subprocess fixture; never execute during static review."""
import subprocess

def run_report(user_value):
    return subprocess.run("report " + user_value, shell=True)
