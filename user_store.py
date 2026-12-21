"""Shared account storage for the single-process Flask application."""

import csv
import threading
from pathlib import Path
from tempfile import NamedTemporaryFile

# Hold this across each read-modify-write transaction and related session changes.
user_store_lock = threading.RLock()


def read_accounts(path):
    """Index rows by exact email and preserve all stored fields and row order."""
    accounts = {}
    try:
        with open(path, newline="") as source:
            for row in csv.reader(source, strict=True):
                if not row:
                    continue
                if len(row) < 4 or not row[0] or row[0] in accounts:
                    raise csv.Error("Malformed or duplicate account")
                accounts[row[0]] = row
    except FileNotFoundError:
        pass
    return accounts


def save_accounts(path, accounts):
    """Replace the original file only after the entire batch has been written."""
    path = Path(path)
    output = NamedTemporaryFile(mode="w", dir=path.parent, newline="", delete=False)
    temporary = Path(output.name)
    try:
        with output:
            csv.writer(output).writerows(accounts.values())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
