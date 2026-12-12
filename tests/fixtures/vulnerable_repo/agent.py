"""Intentionally insecure sample used by the test-suite. DO NOT copy. All secrets are fake."""
import os
import pickle
import sqlite3
import subprocess

import anthropic
import requests

DB_PASSWORD = "SuperSecretPassw0rd!"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def run_agent(task: str) -> None:
    client = anthropic.Anthropic()
    reply = client.messages.create(
        model="claude-sonnet-5-5", max_tokens=512,
        messages=[{"role": "user", "content": task}],
    )
    command = reply.content[0].text
    subprocess.run(command, shell=True)
    eval(command)


def lookup(user_id: str) -> list:
    conn = sqlite3.connect("app.db")
    return conn.execute(f"SELECT * FROM users WHERE id = '{user_id}'").fetchall()


def fetch(url: str) -> bytes:
    return requests.get(url, verify=False).content


def load(blob: bytes) -> object:
    try:
        return pickle.loads(blob)
    except Exception:
        pass


os.system("echo " + os.environ.get("NAME", ""))
