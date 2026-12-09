#!/usr/bin/env python3
"""
Login Attempt Control System
Dark Checkered Background + Bright Login Panel
"""

import hashlib
import hmac
import os
import sqlite3
import time
import tkinter as tk
from tkinter import messagebox
from datetime import datetime, timezone

# ==================== CONFIG ====================
DB_PATH = "userdata.db"
LOG_PATH = "login_attempts.log"
MAX_FAILED_ATTEMPTS = 3
LOCK_DURATION_SECONDS = 5 * 60
PBKDF2_ITERATIONS = 200_000
SALT_SIZE = 16


class LoginSystem:
    def __init__(self):
        self._init_db()
        self._seed_users()

    def _get_conn(self):
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._get_conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    lock_until REAL NOT NULL DEFAULT 0
                )
            """)
            conn.commit()

    def _seed_users(self):
        demo_users = [
            ("alice", "correcthorsebatterystaple"),
            ("bob", "s3cureP@ss!"),
            ("root", "toor"),
            ("neo", "matrix"),
        ]
        for username, password in demo_users:
            self.create_user(username, password)

    @staticmethod
    def _hash_password(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)

    def create_user(self, username: str, password: str) -> bool:
        salt = os.urandom(SALT_SIZE)
        password_hash = self._hash_password(password, salt)
        try:
            with self._get_conn() as conn:
                conn.execute(
                    "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
                    (username, salt, password_hash),
                )
                conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def _is_locked(self, lock_until: float) -> bool:
        return time.time() < lock_until

    def _remaining_lock_seconds(self, lock_until: float) -> int:
        return max(0, int(lock_until - time.time()))

    def _log_attempt(self, username: str, success: bool):
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        status = "SUCCESS" if success else "FAILURE"
        line = f"{timestamp} | user={username!r} | {status}\n"
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)

    def login(self, username: str, password: str) -> tuple[bool, str]:
        GENERIC_FAIL = "Invalid username or password."

        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT id, salt, password_hash, failed_attempts, lock_until FROM users WHERE username = ?",
                (username,),
            ).fetchone()

        if row is None:
            self._log_attempt(username, success=False)
            return False, GENERIC_FAIL

        if self._is_locked(row["lock_until"]):
            remaining = self._remaining_lock_seconds(row["lock_until"])
            minutes = remaining // 60
            seconds = remaining % 60
            msg = f"Account is locked.\nTry again in {minutes}m {seconds}s"
            self._log_attempt(username, success=False)
            return False, msg

        candidate = self._hash_password(password, row["salt"])
        if not hmac.compare_digest(candidate, row["password_hash"]):
            new_attempts = row["failed_attempts"] + 1
            lock_until = 0.0

            if new_attempts >= MAX_FAILED_ATTEMPTS:
                lock_until = time.time() + LOCK_DURATION_SECONDS
                new_attempts = 0

            with self._get_conn() as conn:
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, lock_until = ? WHERE id = ?",
                    (new_attempts, lock_until, row["id"]),
                )
                conn.commit()

            self._log_attempt(username, success=False)

            if lock_until > 0:
                remaining = self._remaining_lock_seconds(lock_until)
                return False, f"Invalid username or password.\nAccount locked for 5 minutes\n({remaining}s remaining)"
            return False, GENERIC_FAIL

        with self._get_conn() as conn:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, lock_until = 0 WHERE id = ?",
                (row["id"],),
            )
            conn.commit()

        self._log_attempt(username, success=True)
        return True, "Login successful!"


class LoginApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Login Attempt Control System")
        self.root.geometry("600x520")
        self.root.resizable(False, False)

        self.system = LoginSystem()
        self._draw_checkered_bg()
        self._build_login_panel()

    def _draw_checkered_bg(self):
        """Dark checkered background"""
        canvas = tk.Canvas(self.root, width=600, height=520, highlightthickness=0)
        canvas.pack(fill="both", expand=True)

        size = 40
        color1 = "#1a1a1a"   # dark gray
        color2 = "#2b2b2b"   # slightly lighter dark gray

        for y in range(0, 520, size):
            for x in range(0, 600, size):
                color = color1 if (x // size + y // size) % 2 == 0 else color2
                canvas.create_rectangle(x, y, x + size, y + size, fill=color, outline="")

        self.canvas = canvas

    def _build_login_panel(self):
        # Bright colorful login panel
        panel = tk.Frame(
            self.root,
            bg="#ffffff",
            highlightbackground="#ff2d55",
            highlightthickness=4,
            bd=0
        )
        self.canvas.create_window(300, 260, window=panel)

        inner = tk.Frame(panel, bg="#ffffff", padx=35, pady=30)
        inner.pack()

        # Title
        tk.Label(
            inner,
            text="Secure Login",
            font=("Segoe UI", 22, "bold"),
            fg="#ff2d55",
            bg="#ffffff"
        ).pack(pady=(0, 5))

        tk.Label(
            inner,
            text="3 wrong attempts → 5 min lock",
            font=("Segoe UI", 10),
            fg="#5856d6",
            bg="#ffffff"
        ).pack(pady=(0, 25))

        # Username
        tk.Label(inner, text="Username", font=("Segoe UI", 11, "bold"),
                 fg="#007aff", bg="#ffffff").pack(anchor="w")
        self.username_var = tk.StringVar()
        self.username_entry = tk.Entry(
            inner,
            textvariable=self.username_var,
            font=("Segoe UI", 12),
            bg="#f2f2f7",
            fg="#000000",
            relief="flat",
            width=26,
            highlightthickness=2,
            highlightbackground="#007aff",
            highlightcolor="#007aff"
        )
        self.username_entry.pack(pady=(4, 15), ipady=7)

        # Password
        tk.Label(inner, text="Password", font=("Segoe UI", 11, "bold"),
                 fg="#34c759", bg="#ffffff").pack(anchor="w")
        self.password_var = tk.StringVar()
        self.password_entry = tk.Entry(
            inner,
            textvariable=self.password_var,
            show="•",
            font=("Segoe UI", 12),
            bg="#f2f2f7",
            fg="#000000",
            relief="flat",
            width=26,
            highlightthickness=2,
            highlightbackground="#34c759",
            highlightcolor="#34c759"
        )
        self.password_entry.pack(pady=(4, 20), ipady=7)

        # Login Button
        self.login_btn = tk.Button(
            inner,
            text="Login",
            font=("Segoe UI", 13, "bold"),
            bg="#ff2d55",
            fg="white",
            activebackground="#ff375f",
            activeforeground="white",
            relief="flat",
            width=18,
            cursor="hand2",
            command=self.attempt_login,
            pady=8
        )
        self.login_btn.pack(pady=5)

        # Status
        self.status_label = tk.Label(
            inner,
            text="",
            font=("Segoe UI", 10),
            fg="#ff3b30",
            bg="#ffffff",
            wraplength=280,
            justify="center"
        )
        self.status_label.pack(pady=(15, 5))

        # Demo accounts
        tk.Label(
            inner,
            text="Demo accounts:\nalice / correcthorsebatterystaple\nbob / s3cureP@ss!\nroot / toor   |   neo / matrix",
            font=("Segoe UI", 8),
            fg="#8e8e93",
            bg="#ffffff",
            justify="center"
        ).pack(pady=(10, 0))

        self.root.bind("<Return>", lambda e: self.attempt_login())
        self.username_entry.focus()

    def attempt_login(self):
        username = self.username_var.get().strip()
        password = self.password_var.get()

        if not username or not password:
            self.status_label.config(text="Please enter both username and password.", fg="#ff3b30")
            return

        success, message = self.system.login(username, password)

        if success:
            self.status_label.config(text=message, fg="#34c759")
            messagebox.showinfo("Success", message)
            self.password_var.set("")
        else:
            self.status_label.config(text=message, fg="#ff3b30")
            self.password_var.set("")
            self.password_entry.focus()


if __name__ == "__main__":
    root = tk.Tk()
    app = LoginApp(root)
    root.mainloop()