import os
import threading
import customtkinter as ctk
from tkinter import filedialog, messagebox
from dotenv import load_dotenv

from app.scanner import FileScannerEngine
from app.threat_intel import VirusTotalClient

load_dotenv()

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class FileGuardGUI(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("SOC Analyst File Guard Engine")
        self.geometry("800x670")  # Expanded slightly to fit the percentage layout cleanly
        
        yara_path = os.path.join(os.path.dirname(__file__), '..', 'rules', 'malware_rules.yar')
        vt_key = os.getenv("VT_API_KEY", "")
        
        self.scanner = FileScannerEngine(yara_rules_path=yara_path)
        self.vt_client = VirusTotalClient(api_key=vt_key)
        
        self.build_ui()

    def build_ui(self):
        self.lbl_title = ctk.CTkLabel(self, text="🛡️ SOC File Guard & Integrity Analyzer", font=ctk.CTkFont(size=22, weight="bold"))
        self.lbl_title.pack(pady=20)

        self.frame_file = ctk.CTkFrame(self)
        self.frame_file.pack(pady=10, padx=20, fill="x")

        self.entry_path = ctk.CTkEntry(self.frame_file, placeholder_text="Target file context path...", width=500)
        self.entry_path.pack(side="left", padx=10, pady=10, expand=True, fill="x")

        self.btn_browse = ctk.CTkButton(self.frame_file, text="Browse", width=100, command=self.browse)
        self.btn_browse.pack(side="right", padx=10, pady=10)

        self.frame_ctrl = ctk.CTkFrame(self)
        self.frame_ctrl.pack(pady=5, padx=20, fill="x")

        self.lbl_theme = ctk.CTkLabel(self.frame_ctrl, text="Visual Scheme:")
        self.lbl_theme.pack(side="left", padx=15)

        self.opt_theme = ctk.CTkOptionMenu(self.frame_ctrl, values=["Dark", "Light"], command=lambda m: ctk.set_appearance_mode(m))
        self.opt_theme.pack(side="left", padx=5)

        # --- UPDATED: PROGRESS TRACKING CONTAINER ---
        self.frame_progress = ctk.CTkFrame(self, fg_color="transparent")
        self.frame_progress.pack(pady=15, padx=20, fill="x")

        self.progress = ctk.CTkProgressBar(self.frame_progress, orientation="horizontal", mode="determinate")
        self.progress.set(0)
        self.progress.pack(side="left", fill="x", expand=True, padx=(0, 10))

        # Percentage tracker text label
        self.lbl_percentage = ctk.CTkLabel(self.frame_progress, text="0%", font=ctk.CTkFont(size=12, weight="bold"), width=45)
        self.lbl_percentage.pack(side="right")
        # --------------------------------------------

        self.btn_scan = ctk.CTkButton(self, text="Execute Static & Intelligence Scan", command=self.trigger_scan, fg_color="#1f538d")
        self.btn_scan.pack(pady=5)

        self.txt_console = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Courier", size=12))
        self.txt_console.pack(pady=15, padx=20, fill="both", expand=True)
        self.append_log("[Initialization Complete] Awaiting file target processing payload...")

    def update_progress(self, float_value):
        """Safely updates both the progress bar and the percentage label dynamically"""
        self.progress.set(float_value)
        percentage_int = int(float_value * 100)
        self.lbl_percentage.configure(text=f"{percentage_int}%")
        # Force the UI interface engine to visually redraw changes on the screen immediately
        self.update_idletasks()

    def append_log(self, text):
        self.txt_console.insert("end", text + "\n")
        self.txt_console.see("end")

    def browse(self):
        fp = filedialog.askopenfilename(title="Select File Blueprint")
        if fp:
            self.entry_path.delete(0, "end")
            self.entry_path.insert(0, fp)
            self.lbl_percentage.configure(text="0%")
            self.append_log(f"[Target Loaded] Selected: {os.path.basename(fp)}")

    def trigger_scan(self):
        target = self.entry_path.get()
        if not target or not os.path.exists(target):
            messagebox.showerror("Error Context", "Target path parsing failed. File invalid.")
            return
        
        self.btn_scan.configure(state="disabled")
        self.btn_browse.configure(state="disabled")
        self.txt_console.delete("1.0", "end")
        self.update_progress(0)

        threading.Thread(target=self.worker_thread, args=(target,), daemon=True).start()

    def worker_thread(self, target_path):
        try:
            filename = os.path.basename(target_path)
            self.append_log(f"[*] Thread Spawned. Running analytics engine on: {filename}")
            
            # Use our new progressive tracker function callback hook
            file_hash = self.scanner.generate_sha256(target_path, progress_callback=self.update_progress)
            self.append_log(f"[✔] Calculated SHA-256: {file_hash}")

            mime_info = self.scanner.validate_mime(target_path)
            self.append_log(f"[+] File True MIME Type: {mime_info['real_mime']}")
            self.append_log(f"[+] Extension Declared: {mime_info['extension']}")
            if mime_info['mismatch']:
                self.append_log("[🚨 MITRE WARNING] Extension mismatch tracked. Possible obfuscation mechanism identified.")

            matches = self.scanner.run_yara(target_path)
            if matches:
                self.append_log(f"[🚨 HEURISTICS TRIGGERED] YARA signatures matched indicators: {matches}")
            else:
                self.append_log("[✔] Local signature scanning passed safely.")

            self.append_log("[*] Contacting external OSINT endpoints...")
            vt_res = self.vt_client.check_hash(file_hash)
            if vt_res['status'] == 'found':
                self.append_log(f"[📊 VirusTotal Interrogation Results]")
                self.append_log(f"   |-- Malicious Determinations: {vt_res['malicious']}")
                self.append_log(f"   |-- Suspicious Flags: {vt_res['suspicious']}")
                if vt_res['malicious'] > 0:
                    self.append_log("[🚨 MALWARE DETECTED] Isolate file immediately. Network threat threshold broken.")
                else:
                    self.append_log("[✔] Hash safely vetted across engine baseline parameters.")
            else:
                self.append_log(f"[!] Intelligence Outcome: {vt_res.get('message', vt_res['status'])}")

        except Exception as e:
            self.append_log(f"[💥 EXCEPTION EVENT] Process failed abruptly: {str(e)}")
        finally:
            self.btn_scan.configure(state="normal")
            self.btn_browse.configure(state="normal")

def main():
    app = FileGuardGUI()
    app.mainloop()