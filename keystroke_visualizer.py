#!/usr/bin/env python3
import datetime as dt
import json
import os
import tkinter as tk
from tkinter import filedialog, messagebox

APP_TITLE = "Keystroke Visualizer (Consent-Based)"
MASK_OUTPUT = False  # set True to mask characters with "*"

class Visualizer(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title(APP_TITLE)
        self.geometry("800x520")
        self.resizable(False, False)

        # State
        self.is_recording = False
        self.buffer = []  # list of dicts: {"t": iso, "key": str, "repr": str}

        # UI
        self._build_ui()

        # Key bindings (only while window focused)
        self.bind("<Key>", self.on_key)

        # Accessibility: remind users about consent
        self.after(500, lambda: messagebox.showinfo(
            "Consent & Scope",
            "This app records keystrokes ONLY while this window is focused.\n"
            "Use it for demos, practice, and testing WITH CONSENT."
        ))

    def _build_ui(self):
        top = tk.Frame(self, padx=12, pady=10)
        top.pack(fill="x")

        self.start_btn = tk.Button(top, text="Start Recording", width=18, command=self.toggle)
        self.start_btn.pack(side="left")

        self.clear_btn = tk.Button(top, text="Clear", width=10, command=self.clear, state="normal")
        self.clear_btn.pack(side="left", padx=(10,0))

        self.export_btn = tk.Button(top, text="Export JSON", width=14, command=self.export, state="normal")
        self.export_btn.pack(side="left", padx=(10,0))

        self.mask_var = tk.BooleanVar(value=MASK_OUTPUT)
        mask_chk = tk.Checkbutton(top, text="Mask chars (*)", variable=self.mask_var)
        mask_chk.pack(side="left", padx=(10,0))

        self.status = tk.Label(top, text="Status: Idle (not recording)")
        self.status.pack(side="right")

        # Display box
        mid = tk.Frame(self, padx=12)
        mid.pack(fill="both", expand=True)
        self.text = tk.Text(mid, height=24, wrap="word", state="disabled")
        self.text.pack(fill="both", expand=True)

        # Footer
        foot = tk.Frame(self, padx=12, pady=8)
        foot.pack(fill="x")
        tk.Label(
            foot,
            text="Scope: Only captures keys while this window has focus. "
                 "Close the app to stop completely."
        ).pack(anchor="w")

    def toggle(self):
        self.is_recording = not self.is_recording
        self.start_btn.config(text="Stop Recording" if self.is_recording else "Start Recording")
        self.status.config(text="Status: Recording…" if self.is_recording else "Status: Idle (not recording)")

    def clear(self):
        self.buffer.clear()
        self._set_text("")
        self.status.config(text="Status: Buffer cleared")

    def export(self):
        if not self.buffer:
            messagebox.showwarning("Nothing to export", "No keystrokes captured yet.")
            return
        default_name = f"keystrokes_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile=default_name,
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")]
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.buffer, f, indent=2)
        messagebox.showinfo("Exported", f"Saved: {path}")

    def on_key(self, event: tk.Event):
        # Capture only while recording & focused
        if not self.is_recording or not self.focus_displayof():
            return

        ts = dt.datetime.now().isoformat(timespec="milliseconds")
        key = event.keysym  # symbolic name (e.g., "a", "Shift_L", "space")
        char = event.char or ""  # actual char (may be "" for modifiers)
        shown = "*" if self.mask_var.get() and char and char.isprintable() else (char or f"[{key}]")

        self.buffer.append({"t": ts, "key": key, "char": char, "shown": shown})
        self._append_text(shown)

    # ---- text utils ----
    def _append_text(self, s: str):
        self.text.config(state="normal")
        # add a space for non-printables so stream is readable
        self.text.insert("end", s if s.strip() else s)
        self.text.see("end")
        self.text.config(state="disabled")

    def _set_text(self, s: str):
        self.text.config(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", s)
        self.text.config(state="disabled")

if __name__ == "__main__":
    Visualizer().mainloop()
