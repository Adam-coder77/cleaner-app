import sys
import os
import hashlib
import requests

# --- 1. الموتور ديال الخدمة (Logic & API) ---

class VirusTotalChecker:
    """Classe dédiée à la communication avec l'API VirusTotal"""
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3/files/"

    def check_file_hash(self, file_hash: str) -> dict:
        if not self.api_key or self.api_key == "VOTRE_API_KEY":
            return {"status": "error", "message": "Clé API non configurée."}
            
        headers = {"accept": "application/json", "x-apikey": self.api_key}
        try:
            response = requests.get(f"{self.base_url}{file_hash}", headers=headers)
            if response.status_code == 200:
                data = response.json()
                stats = data['data']['attributes']['last_analysis_stats']
                return {
                    "status": "success",
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0)
                }
            elif response.status_code == 404:
                return {"status": "not_found", "message": "Fichier inconnu sur VirusTotal."}
            return {"status": "error", "message": f"Code: {response.status_code}"}
        except Exception as e:
            return {"status": "error", "message": str(e)}


class FileScanner:
    """Classe qui gère le scan local et appelle le Checker"""
    def __init__(self, target_directory: str, api_key: str = "", log_callback=None):
        self.target_directory = target_directory
        self.vt_checker = VirusTotalChecker(api_key)
        self.log_callback = log_callback if log_callback else print

    def log(self, message):
        self.log_callback(message)

    def calculate_sha256(self, file_path: str) -> str:
        sha256_hash = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except Exception:
            return ""

    def clean(self):
        self.log(f"⚡ Début du scan dans : {self.target_directory}\n" + "-"*40)
        if not os.path.exists(self.target_directory):
            self.log("❌ Erreur: Le dossier n'existe pas.")
            return

        for root, _, files in os.walk(self.target_directory):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    if os.path.getsize(file_path) == 0:
                        self.log(f"🗑️ [VIDE] Supprimé : {file}")
                        os.remove(file_path)
                    else:
                        file_hash = self.calculate_sha256(file_path)
                        self.log(f"🔍 [ANALYSE] {file} (SHA256: {file_hash[:10]}...)")
                        result = self.vt_checker.check_file_hash(file_hash)
                        if result["status"] == "success":
                            self.log(f"   🚨 Malicieux: {result['malicious']} | Suspect: {result['suspicious']}")
                        else:
                            self.log(f"   ℹ️ Info: {result['message']}")
                except Exception as e:
                    self.log(f"❌ Erreur sur {file}: {e}")
        self.log("\n✅ Scan terminé avec succès !")


# --- 2. الواجهة الأولى: PyQt6 ---

try:
    from PyQt6.QtWidgets import (
        QApplication, QWidget, QVBoxLayout, QHBoxLayout, 
        QLineEdit, QPushButton, QTextEdit, QLabel, QFileDialog, QMessageBox
    )
    from PyQt6.QtCore import Qt
    from PyQt6.QtGui import QFont

    class CleanerPyQtApp(QWidget):
        def __init__(self):
            super().__init__()
            self.init_ui()

        def init_ui(self):
            self.setWindowTitle("File Cleaner & VirusTotal - PyQt6")
            self.setFixedSize(500, 500)
            self.setStyleSheet("background-color: #2c3e50; color: white;")

            layout = QVBoxLayout()

            layout.addWidget(QLabel("Dossier cible :"))
            dir_layout = QHBoxLayout()
            self.dir_input = QLineEdit()
            self.dir_input.setStyleSheet("background-color: #34495e; border: none; padding: 8px; border-radius: 4px; color: white;")
            self.btn_browse = QPushButton("Parcourir")
            self.btn_browse.setStyleSheet("background-color: #e67e22; border: none; padding: 8px 15px; border-radius: 4px; font-weight: bold;")
            self.btn_browse.clicked.connect(self.browse_folder)
            dir_layout.addWidget(self.dir_input)
            dir_layout.addWidget(self.btn_browse)
            layout.addLayout(dir_layout)

            layout.addWidget(QLabel("Clé API VirusTotal (Optionnel) :"))
            self.api_input = QLineEdit()
            self.api_input.setPlaceholderText("Collez votre clé API ici...")
            self.api_input.setStyleSheet("background-color: #34495e; border: none; padding: 8px; border-radius: 4px; color: white;")
            layout.addWidget(self.api_input)

            self.btn_start = QPushButton("Démarrer le Nettoyage")
            self.btn_start.setStyleSheet("background-color: #2ecc71; border: none; padding: 12px; font-size: 14px; font-weight: bold; border-radius: 4px; margin-top: 10px;")
            self.btn_start.clicked.connect(self.start_cleaning)
            layout.addWidget(self.btn_start)

            layout.addWidget(QLabel("Logs d'exécution :"))
            self.log_display = QTextEdit()
            self.log_display.setReadOnly(True)
            self.log_display.setStyleSheet("background-color: #1a252f; border: none; font-family: Consolas; font-size: 11px; padding: 10px; border-radius: 4px;")
            layout.addWidget(self.log_display)

            self.setLayout(layout)

        def browse_folder(self):
            folder = QFileDialog.getExistingDirectory(self, "Choisir le dossier à scanner")
            if folder:
                self.dir_input.setText(folder)

        def append_log(self, text):
            self.log_display.append(text)
            self.log_display.ensureCursorVisible()

        def start_cleaning(self):
            folder = self.dir_input.text()
            if not folder:
                QMessageBox.warning(self, "Erreur", "Veuillez choisir un dossier d'abord.")
                return
            
            self.log_display.clear()
            api_key = self.api_input.text()
            
            scanner = FileScanner(folder, api_key, log_callback=self.append_log)
            self.btn_start.setEnabled(False)
            QApplication.processEvents()
            scanner.clean()
            self.btn_start.setEnabled(True)
except ImportError:
    pass  # Si PyQt6 n'est pas installé


# --- 3. الواجهة الثانية: Tkinter ---

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

class CleanerTkinterApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("File Cleaner & VirusTotal - Tkinter")
        self.geometry("500x520")
        self.configure(bg="#2c3e50")
        self.resizable(False, False)
        self.create_widgets()

    def create_widgets(self):
        main_frame = tk.Frame(self, bg="#2c3e50", padx=15, pady=15)
        main_frame.pack(fill=tk.BOTH, expand=True)

        tk.Label(main_frame, text="Dossier cible :", bg="#2c3e50", fg="white", font=("Arial", 10, "bold")).pack(anchor="w", pady=(0,5))
        
        dir_frame = tk.Frame(main_frame, bg="#2c3e50")
        dir_frame.pack(fill="x", pady=(0, 15))
        
        self.dir_input = tk.Entry(dir_frame, bg="#34495e", fg="white", insertbackground="white", bd=0, font=("Arial", 10))
        self.dir_input.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 10))
        
        btn_browse = tk.Button(dir_frame, text="Parcourir", bg="#e67e22", fg="white", activebackground="#d35400", activeforeground="white", bd=0, font=("Arial", 9, "bold"), command=self.browse_folder)
        btn_browse.pack(side="right", ipady=4, ipadx=10)

        tk.Label(main_frame, text="Clé API VirusTotal (Optionnel) :", bg="#2c3e50", fg="white", font=("Arial", 10, "bold")).pack(anchor="w", pady=(0,5))
        self.api_input = tk.Entry(main_frame, bg="#34495e", fg="white", insertbackground="white", bd=0, font=("Arial", 10))
        self.api_input.pack(fill="x", ipady=6, pady=(0, 15))

        self.btn_start = tk.Button(main_frame, text="Démarrer le Nettoyage", bg="#2ecc71", fg="white", activebackground="#27ae60", activeforeground="white", bd=0, font=("Arial", 12, "bold"), command=self.start_cleaning)
        self.btn_start.pack(fill="x", ipady=8, pady=(0, 15))

        tk.Label(main_frame, text="Logs d'exécution :", bg="#2c3e50", fg="white", font=("Arial", 10, "bold")).pack(anchor="w", pady=(0,5))
        self.log_display = scrolledtext.ScrolledText(main_frame, bg="#1a252f", fg="white", bd=0, font=("Consolas", 9), wrap=tk.WORD)
        self.log_display.pack(fill=tk.BOTH, expand=True)

    def browse_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.dir_input.delete(0, tk.END)
            self.dir_input.insert(0, folder)

    def append_log(self, text):
        self.log_display.insert(tk.END, text + "\n")
        self.log_display.see(tk.END)

    def start_cleaning(self):
        folder = self.dir_input.get()
        if not folder:
            messagebox.showwarning("Erreur", "Veuillez choisir un dossier d'abord.")
            return

        self.log_display.delete("1.0", tk.END)
        api_key = self.api_input.get()

        scanner = FileScanner(folder, api_key, log_callback=self.append_log)
        self.btn_start.config(state="disabled")
        self.update_idletasks()
        scanner.clean()
        self.btn_start.config(state="normal")


# --- 4. اختيار الواجهة عند التشغيل ---

if __name__ == "__main__":
    print("="*40)
    print("  FILE CLEANER & VIRUSTOTAL - SELECTION")
    print("="*40)
    print("1 : Lancer l'interface PyQt6 (Moderne)")
    print("2 : Lancer l'interface Tkinter (Classique)")
    print("="*40)
    
    choix = input("Votre choix (1 ou 2) : ").strip()

    if choix == "1":
        try:
            app = QApplication(sys.argv)
            win = CleanerPyQtApp()
            win.show()
            sys.exit(app.exec())
        except NameError:
            print("Erreur : PyQt6 n'est pas installé ou a rencontré un problème. Lancement de Tkinter par défaut...")
            app = CleanerTkinterApp()
            app.mainloop()
    elif choix == "2":
        app = CleanerTkinterApp()
        app.mainloop()
    else:
        print("Choix invalide. Veuillez relancer le script et choisir 1 ou 2.")