"""Local activity metadata only. No filenames, passwords or keys."""
import sqlite3
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone

class History:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS activity (id INTEGER PRIMARY KEY, at TEXT NOT NULL, operation TEXT NOT NULL, result TEXT NOT NULL)')

    def record(self, operation, success):
        if operation not in ('Encrypt', 'Decrypt', 'Verify', 'Change password'):
            raise ValueError('Unknown operation')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT INTO activity(at,operation,result) VALUES (?,?,?)', (datetime.now(timezone.utc).isoformat(timespec='seconds'), operation, 'Success' if success else 'Failed'))

    def rows(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            return db.execute('SELECT at,operation,result FROM activity ORDER BY id DESC').fetchall()

    def clear(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM activity')
