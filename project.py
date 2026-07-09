# password_checker_app.py
import os
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import random
import string
import tempfile
import webbrowser
import hashlib
import requests
import threading
from zxcvbn import zxcvbn

# ---------- Config / Helpers ----------
def load_common_passwords(filepath="common-passwords.txt"):
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            common_passwords = {line.strip().lower() for line in f if line.strip()}
        return common_passwords
    except FileNotFoundError:
        # small fallback set
        return {"123456", "password", "123456789", "qwerty", "abc123", "111111", "123123", "admin"}


COMMON_PASSWORDS = load_common_passwords()


def password_strength(password):
    result = zxcvbn(password)

    score = result["score"]          # 0-4
    entropy = round(result["guesses_log10"], 2)

    crack_time = result["crack_times_display"][
        "offline_fast_hashing_1e10_per_second"
    ]

    feedback = result["feedback"]

    suggestions = []

    if feedback["warning"]:
        suggestions.append(feedback["warning"])

    suggestions.extend(feedback["suggestions"])

    if score == 0:
        status = "Very Weak"
        color = "#ff3b30"

    elif score == 1:
        status = "Weak"
        color = "#ff9500"

    elif score == 2:
        status = "Moderate"
        color = "#ffcc00"

    elif score == 3:
        status = "Strong"
        color = "#34c759"

    else:
        status = "Very Strong"
        color = "#0a84ff"

    return (
        score,
        status,
        color,
        crack_time,
        entropy,
        suggestions
    )


def generate_password(length=12):
    if length < 6:
        length = 6
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(random.choice(chars) for _ in range(length))


def check_pwned_password(password, timeout=5):
    """
    Uses HIBP k-Anonymity API (range). Returns (found: bool, count: int).
    This function may raise exceptions (network), caller should handle them.
    """
    sha1_pw = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1_pw[:5]
    suffix = sha1_pw[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    res = requests.get(url, timeout=timeout)
    if res.status_code != 200:
        raise RuntimeError(f"HIBP API returned HTTP {res.status_code}")
    for line in res.text.splitlines():
        if ":" not in line:
            continue
        h, count = line.split(":", 1)
        if h == suffix:
            try:
                return True, int(count.strip())
            except Exception:
                return True, 1
    return False, 0


def is_common_password(password):
    return password.lower() in COMMON_PASSWORDS


# ---------- Main Application ----------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Strength Checker")
        # Try to maximize in cross-platform friendly way:
        try:
            self.state('zoomed')  # windows
        except Exception:
            try:
                self.attributes('-zoomed', True)  # some linux
            except Exception:
                pass

        self.configure(bg="black")
        self.password_var = tk.StringVar()
        self.generated_var = tk.StringVar()
        self.password_length = 12

        self.canvas = tk.Canvas(self, bg="black", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", self.repaint_background)

        self.main = tk.Frame(self.canvas, bg="black")
        # place window at top center; coords updated in repaint_background
        self.main_id = self.canvas.create_window((self.winfo_screenwidth() // 2, 100), window=self.main, anchor="n")

        self.build_ui()

    def repaint_background(self, event=None):
        self.canvas.delete("tile")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        tile = 48
        icons = ["🔒", "🛡️", "🔑"]
        font = ("Segoe UI Emoji", 16)
        for y in range(0, h + tile, tile):
            offset = (y // tile) % 2 * (tile // 2)
            for x in range(0, w + tile, tile):
                icon = icons[(x // tile + y // tile) % len(icons)]
                # center icon inside tile
                self.canvas.create_text(x + offset + tile // 2, y + tile // 2, text=icon, font=font, fill="#222222", tag="tile")
        # recenter main window
        self.canvas.coords(self.main_id, w // 2, 80)

    def build_ui(self):
        tk.Label(self.main, text="Password Strength Checker",
                 font=("Segoe UI", 20, "bold"), fg="white", bg="black").pack(pady=(16, 8))

        entry_frame = tk.Frame(self.main, bg="black")
        entry_frame.pack()

        tk.Entry(entry_frame, textvariable=self.password_var, font=("Segoe UI", 14), width=36).pack(ipady=6, pady=(0, 10))

        btns = tk.Frame(self.main, bg="black")
        btns.pack(pady=6)

        self.check_btn = tk.Button(btns, text="🔒 Check Strength", fg="white",
                                   font=("Segoe UI", 14, "bold"), relief="flat", padx=12, pady=8,
                                   bg="#5b078b", activebackground="#34064e", command=self.check_password)
        self.check_btn.pack(side="left", padx=8)

        tk.Button(btns, text="📄 Project Info", fg="white",
                  font=("Segoe UI", 14, "bold"), relief="flat", padx=12, pady=8,
                  bg="#d67316", activebackground="#f57308", command=self.open_project_info).pack(side="left", padx=8)

        # generated password (read-only using normal Entry + state control to keep portability)
        gen_entry = tk.Entry(self.main, textvariable=self.generated_var, font=("Segoe UI", 14), width=36, state="readonly")
        gen_entry.pack(ipady=6, pady=(20, 6))

        fab_frame = tk.Frame(self.main, bg="black")
        fab_frame.pack(pady=8)
        tk.Button(fab_frame, text="+", fg="white",
                  font=("Segoe UI", 20, "bold"), relief="flat", padx=16, pady=4,
                  bg="#171b3f", activebackground="#050624", command=self.toggle_fab).pack()

        # floating action menu (hidden by default)
        self.fab_menu = tk.Frame(self.main, bg="black")
        self.fab_shown = False
        options = [("🔢 Set Length", self.set_length),
                   ("📋 Copy Password", self.copy_pass),
                   ("🔑 Generate Password", self.generate_pass),
                   ("📃 Generate Multiple Passwords", self.generate_multiple_passwords)]
        for text, cmd in options:
            btn = tk.Button(self.fab_menu, text=text, bg="#444444", fg="white",
                            font=("Segoe UI", 12, "bold"), relief="flat", padx=10, pady=6,
                            activebackground="#666666", command=cmd)
            btn.pack(fill="x", pady=4)

    def toggle_fab(self):
        if self.fab_shown:
            self.fab_menu.pack_forget()
        else:
            self.fab_menu.pack(pady=6)
        self.fab_shown = not self.fab_shown

    def copy_pass(self):
        pw = self.generated_var.get()
        if pw:
            try:
                self.clipboard_clear()
                self.clipboard_append(pw)
                messagebox.showinfo("Copied", "Password copied to clipboard!")
            except Exception:
                messagebox.showerror("Error", "Failed to copy to clipboard.")
        else:
            messagebox.showwarning("No Password", "Nothing to copy.")

    def set_length(self):
        win = tk.Toplevel(self)
        win.title("Set Password Length")
        win.geometry("320x160")
        win.configure(bg="black")
        var = tk.IntVar(value=self.password_length)
        tk.Label(win, text="Password length (6–32):", background="black", foreground="white",
                 font=("Segoe UI", 12)).pack(pady=10)
        e = tk.Entry(win, textvariable=var, font=("Segoe UI", 14))
        e.pack(ipady=4, padx=20)

        def save():
            try:
                val = int(var.get())
            except Exception:
                messagebox.showerror("Invalid", "Enter a whole number.")
                return
            if 6 <= val <= 32:
                self.password_length = val
                messagebox.showinfo("Saved", f"Length set to {val}")
                win.destroy()
            else:
                messagebox.showerror("Invalid", "Length must be between 6 and 32")

        tk.Button(win, text="Save", command=save).pack(pady=10)

    def generate_pass(self):
        pw = generate_password(self.password_length)
        # set read-only entry by updating variable (Entry uses textvariable)
        self.generated_var.set(pw)
        messagebox.showinfo("Generated", "Password created!")

    def generate_multiple_passwords(self):
        win = tk.Toplevel(self)
        win.title("Generate Multiple Passwords")
        win.geometry("420x420")
        win.configure(bg="black")

        tk.Label(win, text="Number of Passwords (3 to 5):", background="black", foreground="white",
                 font=("Segoe UI", 11)).pack(pady=10)
        num_var = tk.IntVar(value=3)
        tk.Entry(win, textvariable=num_var, font=("Segoe UI", 12)).pack(ipady=4)

        text_area = scrolledtext.ScrolledText(win, font=("Segoe UI", 12), height=12, width=44)
        text_area.pack(pady=12, padx=8)

        def generate_and_display():
            try:
                n = int(num_var.get())
            except Exception:
                messagebox.showerror("Invalid", "Enter a whole number.")
                return
            if 3 <= n <= 5:
                text_area.delete("1.0", tk.END)
                pwds = [generate_password(self.password_length) for _ in range(n)]
                for pwd in pwds:
                    text_area.insert(tk.END, pwd + "\n")
            else:
                messagebox.showerror("Invalid", "Choose between 3 and 5")

        def copy_to_clipboard():
            text = text_area.get("1.0", tk.END).strip()
            if text:
                try:
                    self.clipboard_clear()
                    self.clipboard_append(text)
                    messagebox.showinfo("Copied", "All passwords copied to clipboard.")
                except Exception:
                    messagebox.showerror("Error", "Failed to copy to clipboard.")
            else:
                messagebox.showwarning("No Passwords", "Nothing to copy.")

        tk.Button(win, text="Generate", command=generate_and_display).pack(pady=6)
        tk.Button(win, text="Copy to Clipboard", command=copy_to_clipboard).pack(pady=6)

    def check_password(self):
        password = self.password_var.get()
        if not password:
            messagebox.showwarning("Input Needed", "Please enter a password.")
            return

        # compute immediate strength info
        score, status, color, crack_time, entropy, suggestions = password_strength(password)
        common = is_common_password(password)

        # prepare a window and show initial info while we run breach check in background
        strength_window = tk.Toplevel(self)
        strength_window.title("Password Strength Details")
        strength_window.geometry("640x540")
        strength_window.configure(bg='black')

        tk.Label(strength_window, text=f"Your Password: {password}", fg="white", bg="black",
                 font=("Segoe UI", 14, "bold")).pack(pady=10)

        canvas_size = 280
        canvas = tk.Canvas(strength_window, width=canvas_size, height=canvas_size, bg='black', highlightthickness=0)
        canvas.pack(pady=18)

        center = canvas_size // 2
        radius = 90
        # background ring
        canvas.create_oval(center - radius, center - radius, center + radius, center + radius, outline="#333333", width=20)

        max_score = 4.0
        extent = (score / max_score) * 360.0
        if extent > 360.0:
            extent = 360.0
        # draw arc (counter-clockwise)
        canvas.create_arc(center - radius, center - radius, center + radius, center + radius,
                          start=90, extent=-extent, style='arc', outline=color, width=20)

        canvas.create_text(center, center, text=status, fill=color, font=("Segoe UI", 20, "bold"))

        crack_label = tk.Label(strength_window, text=f"Estimated Crack Time: {crack_time}",
                               fg=color, bg="black", font=("Segoe UI", 12, "italic"))
        crack_label.pack(pady=4)
        entropy_label = tk.Label(strength_window, 
                                 text=f"Entropy Score: {entropy}",
                                fg="cyan", 
                                bg="black", 
                                font=("Segoe UI", 11, "bold")
)
        entropy_label.pack(pady=2)

        req_frame = tk.Frame(strength_window, bg="black")
        req_frame.pack(pady=18, fill="x", padx=40)

        checks = {
            "At least 8 characters": len(password) >= 8,
            "Contains uppercase letter": any(c.isupper() for c in password),
            "Contains lowercase letter": any(c.islower() for c in password),
            "Contains digit": any(c.isdigit() for c in password),
            "Contains special character": any(c in string.punctuation for c in password)
        }
        tips = []

        if len(password) < 8:
            tips.append("Use at least 8 characters.")

        if not any(c.isupper() for c in password):
            tips.append("Add at least one uppercase letter (A-Z).")

        if not any(c.islower() for c in password):
            tips.append("Add at least one lowercase letter (a-z).")

        if not any(c.isdigit() for c in password):
            tips.append("Add at least one number (0-9).")

        if not any(c in string.punctuation for c in password):
            tips.append("Add at least one special character (!,@,#,$...).")
        

        tk.Label(req_frame, text="Password Requirements:", fg="white", bg="black", font=("Segoe UI", 14, "underline")).pack(anchor="w")

        for req, passed in checks.items():
            color_text = "green" if passed else "red"
            prefix = "✓" if passed else "✗"
            tk.Label(req_frame, text=f"{prefix} {req}", fg=color_text, bg="black", font=("Segoe UI", 12)).pack(anchor="w", padx=16)

        # placeholder pwned label that we'll update when background check completes
        pwned_label = tk.Label(strength_window, text="Checking breaches...", fg="yellow", bg="black", font=("Segoe UI", 12, "bold"))
        pwned_label.pack(pady=8)

        # common password label (immediate)
        if common:
            tk.Label(strength_window, text="⚠️ This password is very common!", fg="orange", bg="black", font=("Segoe UI", 12, "bold")).pack(pady=5)
        else:
            tk.Label(strength_window, text="✔️ This password is not commonly used.", fg="lightgreen", bg="black", font=("Segoe UI", 12)).pack(pady=5)
                    # Display Password Improvement Tips
        if tips:
            tk.Label(
                strength_window,
                text="Tips to Improve Password",
                fg="yellow",
                bg="black",
                font=("Segoe UI", 13, "bold")
            ).pack(pady=(10, 5))

            for tip in tips:
                tk.Label(
                    strength_window,
                    text="• " + tip,
                    fg="white",
                    bg="black",
                    font=("Segoe UI", 11),
                    justify="left",
                    wraplength=500
                ).pack(anchor="w", padx=30)

        # run the network check in a thread so GUI remains responsive
        def run_breach_check():
            try:
                found, count = check_pwned_password(password, timeout=6)
            except Exception as e:
                # schedule an update back on the main thread
                self.after(0, lambda: pwned_label.config(text=f"Could not check breaches ({str(e)})", fg="orange"))
                return
            if found:
                self.after(0, lambda: pwned_label.config(text=f"❌ Found in {count} data breaches!", fg="red"))
            else:
                self.after(0, lambda: pwned_label.config(text="✔️ Not found in known data breaches.", fg="lightgreen"))
                
    

        t = threading.Thread(target=run_breach_check, daemon=True)
        t.start()

    def open_project_info(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".html", mode='w', encoding='utf-8') as f:
            html_content = """
            <html>
            <head>
                <title>Project Information</title>
                <style>
                    body { font-family: Arial; margin: 20px; background-color: black; color: white; }
                    h1 { text-align: left; }
                    table { border-collapse: collapse; width: 100%; margin-top: 10px; color: white; }
                    th, td { border: 1px solid #ccc; padding: 8px; text-align: left; }
                    th { background: #333333; }
                    .section-title { margin-top: 30px; font-size: 18px; font-weight: bold; color: #f2f2f2; }
                </style>
            </head>
            <body>
                <h1>Project Information</h1>
                <p>This project was developed by <strong>Geetha Sai Vineetha</strong> as part of an Ethical Hacking & Cyber Security Internship. It is designed to ensure robust security by evaluating password strength against modern threats and best practices.</p>

                <div class="section-title">Project Details</div>
                <table>
                    <tr><th>Project Name</th><td>Password Strength Checker</td></tr>
                    <tr><th>Description</th><td>Detects common patterns, and provides real-time feedback to enhance security.</td></tr>
                    <tr><th>Start Date</th><td>13-MAY-2026</td></tr>
                    <tr><th>End Date</th><td>04-JULY-2026</td></tr>
                    <tr><th>Status</th><td>Completed</td></tr>
                </table>

                <div class="section-title">Developer Details</div>
                <table>
                    <tr><th>Name</th><th>Email</th></tr>
                    <tr><td>Geetha sai vineetha</td><td>geethasai156@gmail.com</td></tr>
                   
                </table>

                <div class="section-title">Company Details</div>
                <table>
                    <tr><th>Name</th><td>Nethra Coding Solutions</td></tr>
                    <tr><th>Email</th><td>contact@nethracodingsolutions.com</td></tr>
                </table>
            </body>
            </html>
            """
            f.write(html_content)
            webbrowser.open('file://' + os.path.realpath(f.name))


if __name__ == "__main__":
    app = App()
    app.mainloop()
