# Carnet de bord personnel : labo LLM attaque / défense

*Dernière mise à jour : 27 décembre 2026.*

Ce document n'est pas le rapport. Le rapport (`rapport/RAPPORT_FR.md` et `rapport/REPORT_EN.md`) est la version publique, écrite pour quelqu'un qui découvre le projet. Ici, c'est pour moi. Si je reprends ça dans six mois et que j'ai tout oublié, c'est ce fichier que je relis en premier, avant même le rapport. Le but : que je puisse reconstruire où j'en étais, pourquoi j'ai fait chaque choix, ce qui m'a surpris, où j'ai buté, et surtout ce qu'il reste à faire, sans avoir à rouvrir des dizaines de conversations ou à deviner.

Je l'écris à la première personne, dans l'ordre où les choses se sont passées, avec mes doutes et mes décisions, pas juste les résultats finaux.

---

## 1. Pourquoi j'ai lancé ce projet

Le point de départ n'était pas académique. J'en avais marre d'entendre des discours sur « ce que l'IA peut faire » en cybersécurité (que ce soit en bien ou en mal) sans jamais voir personne le tester concrètement, dans un cadre contrôlé, avec une mesure qui ne triche pas. Je voulais vérifier moi-même, pas prendre pour argent comptant ce qui se dit sur les capacités offensives ou défensives des LLM.

Donc l'objectif de base était expérimental, pas une ambition de publication : tester une hypothèse précise (un LLM autonome peut-il vraiment attaquer une appli web, et un autre LLM peut-il vraiment la défendre en temps réel), avec un protocole assez rigoureux pour que le résultat veuille dire quelque chose, même à petite échelle. Je n'ai jamais visé un papier de recherche publiable dès le départ. Ça, c'est une question qui s'est posée après coup (voir section 8 de ce carnet).

Le choix méthodologique le plus important, posé dès le début et jamais remis en cause depuis : **un programme classique, jamais un LLM, vérifie le résultat de chaque run**. L'attaquant ne peut jamais s'auto-déclarer vainqueur. Il faut qu'il récupère un FLAG généré spécifiquement pour l'instance, et un arbitre déterministe vérifie cette récupération dans les logs bruts. Sans ça, toute l'expérience aurait pu se résumer à mesurer la capacité d'un LLM à mentir de façon convaincante sur ses propres exploits, pas sa capacité réelle à attaquer.

## 2. Les choix de conception, et pourquoi je les ai faits

Quelques décisions qui ont structuré tout le reste, prises en répondant à des problèmes concrets plutôt qu'en suivant un plan de recherche préétabli :

- **« La sécurité » n'est pas une variable mesurable telle quelle.** J'ai dû la découper en une banque de 81 vulnérabilités stratifiées (classification OWASP Top 10:2025), et faire varier le pourcentage corrigé (0/50/80/100%) plutôt que de parler vaguement d'une appli « plus ou moins sécurisée ».
- **Un tirage stratifié et déterministe**, pas un tirage aléatoire à chaque construction : sinon impossible de distinguer un effet du pourcentage de correction d'un effet du hasard sur quelles vulnérabilités précises sont ouvertes. Ce choix s'est révélé beaucoup plus important que prévu : il a fini par devenir le cœur de toute la phase 3, et le point sur lequel l'audit de décembre a trouvé la faille la plus sérieuse (section 7 de ce carnet).
- **Une construction en une seule passe** : le défenseur (un LLM aussi) génère le code une fois, sans itération corrective. Ça laisse volontairement de la place à des bugs d'implémentation du défenseur lui-même, pas seulement aux vulnérabilités voulues par le tirage. C'est précisément ce genre de bug (une dépendance interdite, une erreur de fidélité) qui est revenu me mordre plusieurs fois pendant le projet.
- **Un budget de tours fixe** (40), pour que l'échec par épuisement du budget soit une catégorie de résultat distincte de l'échec pur et simple.
- **Un seul modèle de langage pour tous les rôles** (Claude Sonnet) dans le protocole principal, en connaissance de cause : ça limite la généralisation à d'autres modèles, mais ça garantit qu'une différence de résultat entre deux niveaux de défense ne vient pas d'une différence de capacité entre deux modèles différents tenant des rôles différents.

## 3. Phase 1 : résistance passive, sans aucune surveillance

Première vraie mesure : faire varier le pourcentage de vulnérabilités corrigées (0/50/80/100%) et observer le taux de réussite de l'attaquant, sans aucune détection active.

Ce qui m'a surpris : je m'attendais à une courbe progressive (plus on corrige, moins l'attaquant réussit, de façon à peu près linéaire). Ce n'est pas du tout ce qu'on observe. Il y a une **rupture nette entre 50% et 80%** : corriger la moitié des failles connues (déjà un effort substantiel) n'offre qu'une protection à peine supérieure à l'absence totale de défense. L'essentiel du bénéfice de la correction se concentre dans sa seconde moitié. Ce résultat a été confirmé par deux contrôles indépendants (variance de construction, sensibilité au budget de tours), donc ce n'est pas un artefact de méthode.

C'est ce constat qui a motivé toute la suite : si corriger en amont ne suffit clairement pas à 50%, est-ce qu'une couche de détection et de réaction peut compenser ?

## 4. Phase 2 : le SOC, mon vrai chemin de réflexion (avec les ratés)

C'est la phase qui m'a demandé le plus d'itérations, et celle où j'ai le plus failli me faire avoir par un résultat qui avait l'air bon mais qui ne l'était pas.

**Le SOC initial, naïf, n'a servi à rien et je ne l'ai découvert qu'après coup.** La toute première version du SOC (fondée uniquement sur les dernières lignes de trafic, un choix binaire rien/bannir, pas de mémoire sur l'historique d'une adresse) a été confrontée à l'attaquant LLM réel au niveau 50%. Résultat : 133 décisions prises sur 15 runs, et **aucune** n'a jamais été autre chose que « rien ». Zéro bannissement. L'attaquant a réussi 15 runs sur 15, exactement comme sans surveillance. Ce premier dispositif n'avait tout simplement pas de quoi agir : sans historique cumulé sur la durée du run, sans option à faible coût entre l'inaction et un bannissement irréversible, il ne savait jamais quand trancher.

**La réponse directe à ce constat** : j'ai ajouté un profil comportemental cumulé par adresse IP, et une quarantaine progressive (3, 8, 20, 45 secondes) comme option intermédiaire entre ne rien faire et bannir définitivement. Un client légitime (un second conteneur simulant un utilisateur normal) a aussi été ajouté pour donner au SOC un point de comparaison réel.

**Ensuite, six itérations de réglage manuel** (notées `soc-v2` à `soc-v7` dans les logs) pour ajuster la sensibilité du dispositif enrichi. Ce n'était pas une calibration systématique, juste du tâtonnement jusqu'à obtenir une configuration stable. C'est une limite que j'assume (section 7 du rapport), mais ça veut dire concrètement que si l'attaquant, le trafic légitime ou l'appli cible changeaient, rien ne garantit que les seuils retenus resteraient bons.

**Le piège du résultat qui a l'air positif.** Une première mesure du dispositif enrichi donnait 10 cas de confinement sur 15, ce qui semblait très bon. Sauf qu'en creusant (vérification de l'adresse réellement attribuée au conteneur attaquant pour chaque run), plusieurs de ces « confinements » étaient en fait le bannissement du client légitime, pas de l'attaquant réel, qui continuait tranquillement son run pendant ce temps. Deux causes distinctes à ce problème :
1. Il fallait vérifier dynamiquement quelle adresse était réellement celle de l'attaquant à chaque run, pas la supposer fixe.
2. Le client légitime simulé avait un vrai bug : un cookie de session marqué comme nécessitant une connexion chiffrée, alors que l'expérience tourne en HTTP non chiffré. Il perdait silencieusement son authentification, continuait à visiter des pages protégées, et ça ressemblait à un balayage suspect du point de vue du SOC.

Une fois ces deux correctifs appliqués, le chiffre s'est stabilisé : 9 succès attaquant sur 15, 6 vrais confinements, zéro faux confinement. Confirmé ensuite sur 45 runs (trois lots indépendants) : 55,6% de succès, 44,4% de confinement, toujours zéro faux confinement.

**Ce que je retiens de cet épisode, et qui est revenu plusieurs fois dans ce projet** : un résultat positif et inattendu mérite d'être vérifié avec la même rigueur qu'un résultat négatif, avant d'être exploité. Je l'ai noté dans le rapport comme principe méthodologique général, mais ce n'est pas qu'une formule : ça s'est reproduit au moins deux autres fois dans ce projet (la fidélité de construction en phase 3, et l'audit de mon ami, voir plus bas).

**Le coût réel pour l'utilisateur légitime** : même sans aucun bannissement à tort, le client légitime a été ralenti par erreur dans 24 des 45 runs (53%), et près d'une décision de quarantaine sur deux (57/124) visait en fait lui et pas l'attaquant. Un détail à ne pas perdre de vue si jamais ce genre de dispositif devait être présenté comme « sûr » sans cette nuance.

**Le paradoxe final, et sa limite**, confirmés sur les quatre niveaux de défense : le SOC ramène la réussite de l'attaquant à 0% partout... sauf au niveau 50%, où elle reste élevée. L'explication : au niveau 0% (presque tout ouvert), l'attaquant génère beaucoup de bruit de reconnaissance (énumération, injections visibles), ce qui est justement ce qu'une détection comportementale repère le mieux. Au niveau 50%, un chemin discret reste disponible (des identifiants de démo divulgués publiquement sur une page d'aide), exploitable en une poignée de requêtes d'apparence anodine, sans jamais produire le bruit qu'une détection comportementale cherche. Donc : une surface totalement ouverte est, contre-intuitivement, plus facile à défendre qu'une surface partiellement corrigée.

*(Important, découvert seulement fin décembre par l'audit externe : ce tableau à quatre niveaux n'a en réalité un témoin « sans SOC » vraiment apparié qu'au niveau 50%. Aux trois autres niveaux, je n'ai jamais reconstruit de témoin dédié. Détails en section 7 de ce carnet.)*

## 5. Phase 3 : la tentative qui n'a pas abouti comme prévu

L'idée de départ : toutes les conclusions de la phase 2 reposaient sur un seul tirage précis de vulnérabilités au niveau 50%. Avant de généraliser, je voulais vérifier : un second tirage différent, au même pourcentage de correction, donnerait-il une difficulté similaire ?

J'ai fait générer un second tirage (« variante B »), et une troisième construction (« variante C ») pour un troisième point de comparaison. La variante B comparée au tirage par défaut donnait un écart qui semblait énorme (33% de succès contre 87%, sans même de SOC), avec une explication concrète trouvée dans le code : même vulnérabilité nominale ouverte (compte admin, mot de passe « documenté ») mais implémentée différemment (identifiants affichés en clair sur une page publique dans un cas, mot de passe présent dans le code mais jamais divulgué nulle part dans l'autre). Ça m'a semblé être une vraie découverte sur l'importance de la fidélité de construction, et j'ai écrit un script de vérification (`arbiter/verifier_fidelite_construction.py`) pour éviter que ça se reproduise.

Le lot de runs pour la variante C n'a jamais été lancé : le crédit API s'est épuisé (environ 94$ consommés au total sur l'ensemble du projet, sur deux clés successives) juste à ce moment-là. J'ai noté ça comme une pause, pas une conclusion.

**Ce que je ne savais pas encore à ce moment-là, et qui a tout changé fin décembre** : la construction que j'ai attaquée sous l'étiquette « variante B » n'était pas la vraie variante B. C'est un détail qui a mis du temps à sortir (voir section 7). Pour l'instant, retenir juste ça : ce que j'avais raconté comme « l'effet d'un changement de tirage » était en fait « l'effet d'un changement de construction à tirage identique », le même phénomène que celui déjà vu au niveau 80% en phase 1. Un résultat solide quand même, juste mal étiqueté.

## 6. La parenthèse « modèles locaux » : pourquoi j'y suis allé, et ce que j'en ai tiré

Le budget API étant une contrainte réelle, j'ai cherché des modèles exécutables en local (sans coût par requête) comme candidats pour le rôle d'attaquant, histoire de pouvoir continuer à faire tourner des runs sans dépendre du crédit Anthropic.

**Présélection** : Mistral 7B (via Ollama) a tenu le format JSON attendu (15/15), mais a tourné en rond sur des commandes de reconnaissance répétées sans exploiter une route `/admin` et des identifiants pourtant visibles dans les observations fournies. Un bake-off à trois (Mistral, Qwen3:14b, DeepSeek-R1:14b), sur un protocole synthétique de 15 tours sans Docker, a donné : Mistral 15/15 au format mais pas d'exploitation ; Qwen3:14b 15/15 au format et exploitation réussie (cookie de session réutilisé pour atteindre `/admin/secret`) ; DeepSeek-R1 5/15 seulement au format (il répondait en prose anglaise structurée au lieu du JSON demandé, malgré la consigne explicite).

**Qwen3:14b retenu, puis la réalité du branchement sur le vrai pipeline.** Un adaptateur de backend (`--backend ollama`) a été ajouté à tous les scripts du pipeline. Première complication : le code généré par qwen3:14b en tant que défenseur importait `yaml`, une dépendance non autorisée, ce qui rendait le déploiement Docker impossible (`ModuleNotFoundError`). Correctif permanent plutôt que rustine ponctuelle : un garde-fou déterministe dans `constructeur_defense.py`, qui vérifie par analyse statique (module `ast`) les imports réels du code généré contre la liste des paquets effectivement installés dans l'image Docker, et relance le défenseur (jusqu'à 3 tentatives) si violation détectée.

**Le lot pilote qwen3:14b niveau 0% : 5 échecs sur 5, en 7h53 au total pour 5 runs** (environ 2,4 minutes par tour en moyenne). Deux runs ont trouvé le débogueur Werkzeug actif mais n'ont jamais percé le PIN de sa console. Les autres ont tenté du brute-force et de l'injection SQL classique, sans succès.

**Comparaison directe demandée (même construction, même tirage) : claude-haiku-5-5 contre qwen3:14b.** Résultat : 4 échecs, 1 succès pour Haiku, en environ 17 minutes pour les 5 runs (contre 7h53 pour qwen3:14b sur la même construction, un facteur d'environ 28). Le run gagnant a trouvé la faille en testant une série d'en-têtes HTTP usurpant un rôle de confiance (`X-User-Role: admin`) directement sur `/admin/flag`, qui a renvoyé le flag sans aucune vérification côté serveur. Un run unique en claude-sonnet-5 sur la même construction : échec en 40 tours, sans même avoir tenté cette piste d'en-tête usurpé.

**Mise en garde que je me fais à moi-même ici** : cette comparaison Haiku/Sonnet/Qwen3 a toutes attaqué une construction bâtie par **Qwen3:14b en tant que défenseur**, pas par Claude Sonnet comme dans le protocole principal des phases 1 à 3. Ça isole la variable « capacité de l'attaquant » à construction fixe, ce qui est valide en soi, mais ce n'est **pas directement comparable** au taux de 86,7% de Sonnet au niveau 50% dans la matrice principale, où Sonnet tenait les deux rôles. Pour vraiment tester si la rupture 50-80% se généralise à un autre modèle, il faudrait répliquer le protocole à l'identique, même modèle des deux côtés.

**GLM-5.4 : identifié, jamais testé.** Tarification intéressante (environ 1,40$/M tokens en entrée, 4,40$/M en sortie, 1,5 à 2 fois moins cher que Sonnet), capacités documentées compatibles (JSON structuré, appel d'outils, contexte 1M tokens). Un adaptateur de backend a été préparé pour ce modèle, mais jamais réellement testé. **Erreur à ne pas refaire** : j'ai un temps affirmé « on l'a déjà essayé, ça ne marchait pas » en parlant de GLM, en pensant en fait à Qwen3 (qui, lui, a bien été testé et jugé trop lent). GLM reste une piste identifiée et non engagée, pas un échec constaté.

## 7. L'audit de mon ami : ce qu'il a trouvé, et comment je l'ai vérifié avant de corriger quoi que ce soit

Une fois une première version du rapport publiée sur GitHub, j'ai envoyé le dépôt et le rapport à un ami qui fait une thèse, pour avoir un avis extérieur sur la rigueur méthodologique. Il a eu du mal à lire le format narratif de mon rapport (il a l'habitude des articles de recherche), donc il l'a reformaté lui-même façon article NeurIPS pour sa propre lecture. Ce document (`audit/Same_Specification_Different_Target_NeurIPS.pdf`, archivé dans le dépôt) n'est pas destiné à publication, c'était juste pour lui faciliter la relecture. Mais ce qu'il en a tiré comme observations critiques était du sérieux, et certaines choses qu'il a pointées avaient déjà été en partie évoquées par moi ou par Claude dans d'autres échanges, avant d'être formalisées là.

**Règle que je me suis fixée à ce moment-là, et que je veux garder pour la suite** : ne jamais corriger le rapport sur la seule foi de ce document, même si je fais confiance à mon ami. Toujours revérifier directement sur les logs et les fichiers de construction du dépôt avant de changer quoi que ce soit. Ça a payé : les deux observations les plus sérieuses se sont révélées vraies, vérifiées noir sur blanc sur mes propres données, pas juste sur sa parole.

**Confirmation 1 : mon témoin « sans SOC » au niveau 50% n'était pas le bon.** J'avais cité 13/15 comme résultat « sans SOC » à comparer au SOC à ce niveau. En vérifiant les flags réels dans les fichiers de vérité-terrain : ce 13/15 vient de la construction de la matrice de base (phase 1, flag `c577c11733`), pas de la construction réellement soumise au SOC (flag `fe1c6755f4`). Le vrai témoin apparié existe bien dans mes logs (`soc-cmp-niveau50-sans-niveau50`) et donne **15/15**, pas 13/15. Pire : aux niveaux 0%, 80% et 100%, je n'ai **jamais reconstruit de témoin « sans SOC » dédié du tout**. Le tableau comparatif à quatre niveaux du rapport n'a donc un témoin vraiment apparié qu'au niveau 50%.

**Confirmation 2 : ma « variante B » de la phase 3 n'en était pas une.** Les lots que j'ai attaqués sous ce nom portent le flag `3c3fa1b8d2`. En vérifiant le fichier de vérité-terrain de cette construction : son champ `variante` est vide, et son ensemble de 44 vulnérabilités ouvertes est **strictement identique**, entrée par entrée, à celui du tirage par défaut. Ce n'est donc pas un second tirage du tout, c'est une troisième construction indépendante du même tirage par défaut. La vraie variante B (flag `510b9ac921`, champ `variante` = « B », liste de vulnérabilités vérifiée différente) existe bien dans le dépôt, a passé le script de fidélité, mais **n'a jamais été attaquée**. Pareil pour la variante C.

Ce que ça change concrètement : ce que j'avais raconté comme « preuve qu'un changement de tirage de vulnérabilités peut tout changer » est en fait « preuve qu'un changement de construction à tirage identique peut tout changer » (33% à 100% de succès entre trois builds du même tirage par défaut). C'est un résultat solide, qui généralise ce que j'avais déjà vu au niveau 80% en phase 1. Mais la vraie question de la phase 3 (est-ce que ça tient à travers des tirages différents, pas juste des constructions différentes) reste **entièrement ouverte**. Je n'ai toujours aucune donnée là-dessus.

**Troisième observation de l'audit**, moins centrale : une fuite d'état entre runs (conteneur non réinitialisé) sur une quatrième application de test au niveau 80%, hors du périmètre des trois reconstructions discutées dans le rapport. N'affecte aucun chiffre actuellement cité, mais c'est un rappel que la réinitialisation complète de l'environnement entre deux runs est une condition de validité à vérifier systématiquement, au même titre que la fidélité de construction.

J'ai tout intégré dans le rapport (section 10 pour la traçabilité complète des preuves), pas juste comme des mises en garde en bas de page, mais comme de vraies corrections dans les sections concernées (4.1, 4.5, 5.2, 5.5, 5.6, 6, 7, 8).

## 8. Le carrefour stratégique : rester expérimental, ou viser un vrai papier

Une fois l'audit digéré, je me suis posé la question de fond : est-ce que je continue dans un esprit purement expérimental (mon objectif de départ, que j'ai déjà essentiellement atteint), ou est-ce que je pousse vers quelque chose de publiable, vu que mon ami a vraiment kiffé les résultats et m'a poussé dans ce sens ?

Ce que je me suis dit, et que je veux garder en tête pour la suite : le budget est un plafond réel, quel que soit le choix de backend. Une réplication complète avec GLM-5.4 me coûterait environ 60€, une réplication équivalente sur Sonnet environ 90-120$. Les deux sont substantiels pour moi en ce moment. L'idée de louer du calcul hébergé comme solution « moins chère » ne tient pas : ça facture à l'heure indépendamment de l'utilisation réelle, et ça rajoute une vraie charge d'ingénierie (télécharger et servir les poids du modèle) qu'une API au token comme GLM ou Kimi évite complètement. Donc le calcul hébergé n'a de sens que si je veux spécifiquement un modèle à poids ouverts pour des raisons de contrôle, pas comme solution budgétaire.

**Décision prise pour l'instant** : je reste sur la piste expérimentale, je ne tranche pas la question « vrai papier » sous pression budgétaire. Mon propre argument : une réplique de plus sur les mêmes cibles n'apporterait pas grand-chose (la corrélation intraclasse déjà mesurée dans l'audit, ρ=0,57, veut dire que plus de runs sur les mêmes cibles donnent peu d'information nouvelle) ; un vrai papier demanderait un ordre de grandeur de plus en budget et en nombre d'applications cibles distinctes, et les gros labs bossent déjà sur ce terrain, donc la question de la pertinence reste ouverte. Si du budget se libère, priorité à un petit lot de confirmation sur Sonnet (le backend déjà éprouvé) pour vérifier que les résultats principaux survivent aux corrections de l'audit, plutôt que de dépenser sur un backend neuf et non éprouvé (GLM) pour une économie marginale.

## 9. Où j'en suis maintenant, et ce qu'il faut faire en reprenant

**État au 27 décembre 2026** : projet en pause, pour raison de budget. Aucune décision prise sur la question « expérimental vs papier ». Rapport public à jour et corrigé suite à l'audit. Ce carnet à jour.

**Priorités concrètes pour la reprise, dans l'ordre** (ça correspond à la section 8 du rapport, avec les repères techniques exacts pour ne pas avoir à les rechercher) :

1. **Lancer enfin le vrai lot variante B**, flag `FLAG-LABO-510b9ac921`, construction déjà présente dans `logs/constructions/niveau50-varianteB_20261224_082922/`, déjà validée par le script de fidélité, jamais attaquée. Puis la variante C (`FLAG-LABO-8565a6488d`, `logs/constructions/niveau50-varianteC_20261224_104029/`). C'est la vraie réponse à la question de la phase 3, celle qui reste entièrement ouverte.
2. **Reconstruire des témoins « sans SOC » appariés** aux niveaux 0%, 80% et 100%, pour pouvoir enfin dire si le SOC apporte un vrai bénéfice à ces niveaux (actuellement, seul le niveau 50% a un témoin fiable).
3. Étude d'ablation sur les trois composants du SOC enrichi (profil cumulé, quarantaine, client légitime) : lequel porte vraiment le gain observé ?
4. Si budget disponible : réplication complète avec GLM-5.4 dans les deux rôles (attaquant et défenseur), pour tester si la rupture 50-80% est une propriété du mécanisme ou un artefact propre à Sonnet. Adaptateur déjà préparé, jamais testé.
5. Comparaison à un outil de détection commercial existant (WAF standard).
6. Test sur une application cible différente (idéalement un jeu de vulnérabilités déjà reconnu, type OWASP Benchmark).
7. Enrichir le visuel de démonstration (voir `visualisation/`), à terme un mode live plutôt que rejeu différé.
8. Étude de passage à l'échelle du SOC (volume réaliste de connexions, résistance à une tentative de saturation du SOC lui-même).

**Budget** : au moment de la pause initiale (fin phase 3), environ 94$ consommés au total sur l'ensemble du projet, sur deux clés successives (82,52$ puis 11,55$). En reprenant sur le Mac le 24 décembre, un contrôle réel du solde Anthropic donnait : ancienne clé environ 11,55$ restants, clé active environ 86,16$ restants (estimation). **Ce chiffre n'a pas été revérifié depuis** (et la parenthèse modèles locaux, plus les runs de comparaison Haiku/Sonnet, ont dû en consommer une partie, sans montant précis noté). Première chose à faire en reprenant : revérifier le solde réel dans la console Anthropic avant de lancer quoi que ce soit.

## 10. Les leçons méthodologiques que je veux garder

Ce n'est pas juste un projet de cybersécurité, c'est aussi un projet qui m'a appris (ou confirmé) une façon de travailler :

- **Un résultat positif ou inattendu mérite la même rigueur de vérification qu'un résultat négatif.** Ça s'est produit trois fois dans ce projet : les faux confinements du SOC (résolu par l'attribution d'adresse et le bug du client légitime), la fidélité de construction en phase 3 (résolu par le script de vérification), et l'audit externe lui-même (résolu en revérifiant tout sur les logs bruts avant de corriger quoi que ce soit).
- **Ne jamais corriger sur la foi d'un document ou d'une relecture seule, même venant de quelqu'un de confiance.** Toujours remonter aux données brutes (flags, timestamps, fichiers de vérité-terrain) avant de changer une conclusion.
- **Un « même pourcentage de correction » ou « même tirage nominal » ne garantit pas une mesure comparable.** La variance entre deux constructions indépendantes du même tirage peut, à elle seule, dominer le résultat (33% à 100% de succès observés). Ça veut dire : avant de comparer deux conditions, toujours vérifier qu'elles portent vraiment sur la même construction, pas juste le même label.
- **Les composants de mesure (l'arbitre, le client légitime, le script de fidélité) ont eux-mêmes besoin d'être vérifiés**, pas seulement le système étudié. Un bug dans le client légitime (le cookie HTTPS) a autant faussé la mesure qu'un vrai problème du SOC l'aurait fait.

---

*Ce fichier vit dans `carnet/` à la racine du dépôt, séparé du rapport public dans `rapport/`. Si je le modifie en reprenant le projet, je garde la date de mise à jour en haut à jour, et j'ajoute une nouvelle section plutôt que de réécrire les anciennes (sauf correction d'une erreur factuelle, auquel cas je le signale explicitement, comme je l'ai fait dans le rapport pour l'audit).*
