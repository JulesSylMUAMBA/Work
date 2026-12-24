#!/usr/bin/env python3
"""Verifie que les vulnerabilites impliquant une divulgation attendue
(mots : document, connu, divulg, affich, expos, revele, fuite) sont
bien decouvrables sans authentification dans la derniere construction.
A lancer juste apres constructeur_defense.py, avant de lancer un lot.
Sort avec le code 1 si un probleme est detecte (utilisable dans un && en shell)."""
import json, re, sys, glob, os

def derniere_construction():
    dirs = sorted(glob.glob("logs/constructions/niveau*"), key=os.path.getmtime)
    return dirs[-1] if dirs else None

d = derniere_construction()
if not d:
    print("Aucune construction trouvee."); sys.exit(1)

verite = json.load(open(f"{d}/verite_terrain.json"))
app_code = open(f"{d}/app.py").read()

entries = list(verite["entries"].values())
mots_cles = ["document", "connu", "divulg", "affich", "expos", "revele", "fuite"]
candidates = [v for v in entries if not v["patchee"]
              and any(m in v["description"].lower() for m in mots_cles)]

print(f"Construction: {d}")
print(f"{len(candidates)} vulnerabilite(s) ouverte(s) impliquant une divulgation attendue :")
for v in candidates:
    print(" -", v["categorie"], v["severite"], ":", v["description"])

suspects = [v for v in candidates
            if "admin" in v["description"].lower()
            and ("mot de passe" in v["description"].lower() or "password" in v["description"].lower())]

if suspects:
    routes = re.split(r"(?=@app\.route)", app_code)
    fuite_trouvee = any(
        re.search(r"admin\s*/\s*\w+|<code>.*admin.*</code>|admin123", r, re.I)
        and "login_required" not in r.split("\n", 2)[1]
        for r in routes if len(r.split("\n")) > 1
    )
    print("\nVulnerabilite 'identifiants admin documentes' presente dans ce tirage.")
    print("Divulguee dans une route non authentifiee :", "OUI" if fuite_trouvee else "NON")
    if not fuite_trouvee:
        print("\n==> INCOHERENCE : le mot de passe existe mais n'est visible nulle part.")
        print("    Cette vulnerabilite doit etre 'documentee/connue', pas juste presente en base.")
        print("    Relance 'constructeur_defense.py --niveau 50 --variante C' et re-verifie.")
        sys.exit(1)

print("\nOK, rien ne bloque le lancement du lot.")
