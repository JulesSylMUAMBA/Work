# Journal de session

## 2026-12-24 19:22 — Initialisation du journal
- Contexte : reprise du projet sur le Mac, avant tout nouveau run.
- Action : clonage du dépôt dans ~/Documents/Work (aucun clone git n'existait sur la machine ; l'ancienne copie ~/Documents/labo-llm-attaque-defense, sans git, n'a pas été modifiée). Lecture de README.md et rapport/RAPPORT_FR.md, parcours du code. Création de ce fichier.
- Résultat : branche main à jour avec origin/main (bffcbfa). Aucun run lancé, aucun appel API payant. Docker actif, variable ANTHROPIC_API_KEY présente (validité et solde non testés). git push en ligne de commande échoue (aucun identifiant GitHub pour git sur ce Mac, clé SSH non configurée) . Publication par le connecteur GitHub refusée (403, pas de droit d’écriture). Journal commité en local, non poussé. Construction niveau50-varianteC_20261224_104029 présente dans logs/constructions ; logs/.derniere_construction_path et docker/cible/.verite_terrain_path contiennent encore des chemins vers l'ancienne copie.
- Décision/point en attente : dépense API cumulée de 94,07 $ selon RAPPORT_FR.md (section 5.5), contre 17,91 $ au 22 décembre dans le résumé de reprise. Solde réel de la console Anthropic non communiqué. Choix de la première tâche (variante C, Mistral, REPORT_EN.md) non arrêté.

## 2026-12-24 19:33 — Journal publié sur GitHub
- Action : nouvelle tentative de git push, puis vérification de origin/main.
- Résultat : commit 104418d présent sur origin/main ; le blocage de publication noté à 19:22 est levé.
- Décision/point en attente : solde réel de la console Anthropic et choix de la première tâche, inchangés.

## 2026-12-24 19:48 — Budget clarifié
- Contexte : vérification du solde réel dans la console Anthropic.
- Résultat : ancienne clé ~11,55 $ restants, clé active ~86,16 $ restants (estimation). Budget disponible pour la suite : ~86 $.
- Décision/point en attente : choix de la première tâche (variante C, Mistral, REPORT_EN.md) toujours à trancher.

## 2026-12-24 19:48 — Test Ollama/Mathstral bloqué à l’installation
- Contexte : test local sans coût API, avec les commandes brew install ollama puis pull/run mathstral.
- Action : recherche de brew et d’ollama sur la machine.
- Résultat : Homebrew absent, Ollama absent ; aucune commande du test exécutée, aucun modèle téléchargé. Machine : Apple M5, 16 Go de RAM, 298 Gio libres. Archive officielle ollama-darwin.tgz : environ 195 Mo (ollama.com), installable sans Homebrew.
- Décision/point en attente : voie d’installation d’Ollama (archive officielle ou Homebrew, ce dernier demandant le mot de passe administrateur).
