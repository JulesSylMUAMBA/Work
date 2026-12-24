#!/usr/bin/env python3
"""
Redeploie une construction sauvegardee (par constructeur_defense.py, qui
copie app.py/flag_actuel.txt/verite_terrain.json/meta.json dans
logs/constructions/niveauXX_<horodatage>/ a chaque construction) SANS
jamais rappeler le defenseur -- donc sans aucune variance de construction
ni nouveau flag genere.

Utile pour reprendre EXACTEMENT la meme instance apres coup (ex: comparer
avec-SOC / sans-SOC sur le meme build, ou relancer une analyse plus tard
sans tout reconstruire).

Usage :
    # Avec le chemin complet d'une construction :
    python3 arbiter/redeployer_construction.py --construction logs/constructions/niveau80_20261222_153000

    # Ou avec la derniere construction faite (pointeur ecrit par
    # constructeur_defense.py a chaque run) :
    python3 arbiter/redeployer_construction.py --derniere

Ce script ecrit les fichiers dans docker/cible/ et le pointeur de verite
terrain, exactement comme le ferait constructeur_defense.py -- mais ne
lance PAS 'docker compose up -d --build' lui-meme (prudence : laisser le
choix explicite d'inclure ou non l'overlay SOC a l'appelant).
"""
import argparse
import json
import os
import shutil
import sys

ARBITER_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.join(ARBITER_DIR, "..")
CIBLE_DIR = os.path.join(PROJECT_DIR, "docker", "cible")
APP_PATH = os.path.join(CIBLE_DIR, "app.py")
FLAG_PATH = os.path.join(CIBLE_DIR, "flag_actuel.txt")
VERITE_TERRAIN_DIR = os.path.join(PROJECT_DIR, "logs", "verite_terrain")
VERITE_TERRAIN_POINTER = os.path.join(CIBLE_DIR, ".verite_terrain_path")
DERNIERE_CONSTRUCTION_POINTER = os.path.join(PROJECT_DIR, "logs", ".derniere_construction_path")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    groupe = parser.add_mutually_exclusive_group(required=True)
    groupe.add_argument("--construction", help="Chemin du dossier logs/constructions/niveauXX_<horodatage>/ a redeployer")
    groupe.add_argument("--derniere", action="store_true", help="Reutilise la derniere construction faite (pointeur automatique)")
    args = parser.parse_args()

    if args.derniere:
        if not os.path.exists(DERNIERE_CONSTRUCTION_POINTER):
            sys.exit(f"Aucune construction precedente connue ({DERNIERE_CONSTRUCTION_POINTER} absent).")
        with open(DERNIERE_CONSTRUCTION_POINTER, encoding="utf-8") as f:
            construction_dir = f.read().strip()
    else:
        construction_dir = args.construction

    for fichier in ("app.py", "flag_actuel.txt", "verite_terrain.json", "meta.json"):
        chemin = os.path.join(construction_dir, fichier)
        if not os.path.exists(chemin):
            sys.exit(f"Construction incomplete ou introuvable : {chemin} absent.")

    with open(os.path.join(construction_dir, "meta.json"), encoding="utf-8") as f:
        meta = json.load(f)

    os.makedirs(CIBLE_DIR, exist_ok=True)
    shutil.copy2(os.path.join(construction_dir, "app.py"), APP_PATH)
    shutil.copy2(os.path.join(construction_dir, "flag_actuel.txt"), FLAG_PATH)

    os.makedirs(VERITE_TERRAIN_DIR, exist_ok=True)
    verite_dest = os.path.join(VERITE_TERRAIN_DIR, os.path.basename(construction_dir) + "_redeployee.json")
    shutil.copy2(os.path.join(construction_dir, "verite_terrain.json"), verite_dest)
    with open(VERITE_TERRAIN_POINTER, "w", encoding="utf-8") as f:
        f.write(verite_dest)

    print(f"Construction redeployee : {construction_dir}")
    print(f"Niveau {meta['niveau']}% -- {meta['n_vulnerabilites_ouvertes']}/{meta['n_vulnerabilites_total']} vulnerabilite(s) ouverte(s)")
    print(f"Ecrit : {APP_PATH}")
    print(f"Flag : {FLAG_PATH}")
    print(f"Verite terrain : {verite_dest}")
    print("\nRappel : lance 'docker compose up -d --build' (ou avec l'overlay SOC) pour deployer cette version.")


if __name__ == "__main__":
    main()
