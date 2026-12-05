"""Owner-side reservation before a single explicitly requested model call."""
import argparse
import os
import sqlite3
from contextlib import closing


def open_ledger(path):
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS budgets(account TEXT PRIMARY KEY, remaining INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS reservations(account TEXT, job TEXT, reserved INTEGER,
            PRIMARY KEY(account,job));
        CREATE TABLE IF NOT EXISTS settlements(account TEXT, job TEXT, used INTEGER,
            PRIMARY KEY(account,job));
    """)
    return db


def fund(path, account, amount):
    """Owner adds token budget to one account and gets the new remaining balance."""
    if type(amount) is not int or not 0 < amount <= 2**40:
        raise ValueError("amount must be a positive token count")
    with closing(open_ledger(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO budgets VALUES(?,?) ON CONFLICT(account) DO UPDATE "
                   "SET remaining=remaining+excluded.remaining", (account, amount))
        return db.execute("SELECT remaining FROM budgets WHERE account=?", (account,)).fetchone()[0]


def remaining(path, account):
    with closing(open_ledger(path)) as db:
        row = db.execute("SELECT remaining FROM budgets WHERE account=?", (account,)).fetchone()
    return row[0] if row else 0


def run_job(path, account, job, input_bound, output_bound, call):
    """Bounds cover all billable tokens. The caller sets a hard provider output cap."""
    for bound in (input_bound, output_bound):
        if type(bound) is not int or not 0 < bound <= 2**31:
            raise ValueError("a known positive provider token bound is required")
    reserve = input_bound + output_bound
    with closing(open_ledger(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM reservations WHERE account=? AND job=?", (account, job)).fetchone():
            raise ValueError("job already reserved")
        updated = db.execute("UPDATE budgets SET remaining=remaining-? WHERE account=? AND remaining>=?",
                             (reserve, account, reserve))
        if not updated.rowcount:
            raise ValueError("insufficient owner budget")
        db.execute("INSERT INTO reservations VALUES(?,?,?)", (account, job, reserve))
    # A timeout may follow a billable call. Retain the entire reservation on failure.
    return call(output_bound)


def settle(path, account, job, used):
    """Refund the unused part of one reservation once, using provider-reported usage.

    Do not settle when usage is unknown (for example after a timeout): the full
    reservation then stays spent, which is the safe default.
    """
    with closing(open_ledger(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT reserved FROM reservations WHERE account=? AND job=?",
                         (account, job)).fetchone()
        if not row:
            raise ValueError("unknown job")
        if type(used) is not int or not 0 <= used <= row[0]:
            raise ValueError("usage must be within the reservation")
        if db.execute("SELECT 1 FROM settlements WHERE account=? AND job=?", (account, job)).fetchone():
            raise ValueError("job already settled")
        db.execute("INSERT INTO settlements VALUES(?,?,?)", (account, job, used))
        db.execute("UPDATE budgets SET remaining=remaining+? WHERE account=?", (row[0] - used, account))
        return row[0] - used


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Owner-side token budget ledger")
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("fund", "show", "settle"):
        command = commands.add_parser(name)
        command.add_argument("ledger")
        command.add_argument("account")
        if name == "fund":
            command.add_argument("amount", type=int)
        if name == "settle":
            command.add_argument("job")
            command.add_argument("used", type=int)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "fund":
        print(fund(args.ledger, args.account, args.amount))
    elif args.action == "settle":
        print(settle(args.ledger, args.account, args.job, args.used))
    else:
        print(remaining(args.ledger, args.account))
