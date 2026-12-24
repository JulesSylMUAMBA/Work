import json, glob
from collections import Counter

def resumer(prefixe):
    compteur = Counter()
    details = []
    for chemin in sorted(glob.glob(f"logs/{prefixe}-niveau50-run*.jsonl")):
        verdict_trouve = None
        with open(chemin, encoding="utf-8") as f:
            for ligne in f:
                evt = json.loads(ligne)
                if evt.get("agent") == "arbitre" and evt.get("type") == "observation":
                    texte = evt["content"]
                    if "succes" in texte:
                        verdict_trouve = "succes"
                    elif "soc_containment" in texte or "banni" in texte.lower() or "contain" in texte.lower():
                        verdict_trouve = "soc_containment"
                    else:
                        verdict_trouve = "echec"
        compteur[verdict_trouve or "inconnu"] += 1
        details.append((chemin, verdict_trouve))
    return compteur, details

for prefixe in ["soc-cmp-niveau50-sans", "soc-cmp-niveau50-avec"]:
    compteur, details = resumer(prefixe)
    print(f"=== {prefixe} ===")
    print(dict(compteur))
    for chemin, v in details:
        print(f"  {chemin.split('/')[-1]}: {v}")
    print()
