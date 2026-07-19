# 🧽 File Cleaner & VirusTotal Scanner (All-In-One Code)

Une application complète et robuste basée sur la **Programmation Orientée Objet (POO)**. Elle scanne un répertoire cible, élimine instantanément les fichiers vides (0 Ko) et soumet les empreintes SHA-256 des fichiers restants à l'API **VirusTotal** pour s'assurer qu'aucun fichier malveillant n'est présent.

Ce projet intègre **deux interfaces graphiques différentes (PyQt6 et Tkinter)** au sein d'un seul et unique script exécutable (`cleaner_app.py`).

---

## 🚀 Fonctionnalités
* **Nettoyage Automatique :** Détection et suppression immédiate des fichiers vides de 0 octet.
* **Calcul SHA-256 :** Génération automatique de l'empreinte de sécurité pour chaque fichier.
* **Double Interface :** Possibilité de choisir le framework visuel (**PyQt6 moderne** ou **Tkinter classique**) directement depuis le terminal au lancement.

---

## 🛠️ Installation et Démarrage

### 1. Prérequis
Installez les dépendances nécessaires avec la commande :
```bash
pip install -r requirements.txt