# Résistance et détection d'intrusion pilotées par des grands modèles de langage (LLM) : une expérience contrôlée d'attaque et de défense automatisées

*Rapport complet — 24 décembre 2026*

---

## Résumé

Ce travail pose une question simple à énoncer et difficile à répondre : quand un grand modèle de langage[^llm] (un « LLM », la technologie derrière les assistants conversationnels actuels) est utilisé pour attaquer une application web de façon totalement autonome, quelle quantité d'effort de défense — et quel type d'effort — suffit à l'arrêter ? Et est-ce qu'un autre modèle de langage, chargé cette fois de surveiller et de réagir en temps réel, peut compenser une défense imparfaite ?

Pour répondre, nous avons construit un laboratoire expérimental entièrement isolé (environnement Docker[^docker], sans accès à Internet ni à la machine hôte) dans lequel un agent attaquant, un agent défenseur et, dans un second temps, un agent de surveillance (le SOC[^soc]) sont chacun incarnés par un LLM, et où un programme classique — jamais un LLM — vérifie objectivement le résultat de chaque tentative, sans jamais faire confiance à ce que l'attaquant prétend avoir accompli.

Le travail s'est déroulé en trois phases, chacune motivée par les limites et les questions laissées ouvertes par la précédente :

- **Phase 1 — résistance passive.** Sans aucune surveillance active, nous avons fait varier le pourcentage de vulnérabilités effectivement corrigées (0%, 50%, 80%, 100%) et mesuré le taux de réussite de l'attaquant. Résultat : la protection ne s'améliore pas progressivement avec le pourcentage de correctifs — il existe une rupture nette entre 50% et 80%. En dessous de cette rupture, corriger la moitié des failles connues ne protège presque pas mieux que ne rien corriger du tout (87% de réussite contre 100%).
- **Phase 2 — détection et réaction.** Face à ce constat, nous avons ajouté un agent de surveillance (le SOC) capable d'observer le trafic réseau et de réagir — ralentir ou bannir une adresse suspecte — sans jamais voir le code de l'application ni la liste des vulnérabilités. Ce dispositif s'est révélé très efficace à presque tous les niveaux de défense testés, ramenant la réussite de l'attaquant à 0%, sauf précisément au niveau 50% — celui-là même où la phase 1 avait identifié la rupture. Nous avons identifié pourquoi : à ce niveau, un chemin d'exploitation silencieux (des identifiants de démonstration affichés publiquement) reste disponible, et ce chemin ne génère aucun signal anormal détectable par une surveillance fondée sur le comportement du trafic.
- **Phase 3 — le résultat tient-il à un seul tirage ?** Avant d'accepter cette conclusion comme générale, nous avons testé un second jeu de vulnérabilités au même niveau de défense (50%), pour vérifier si le constat de la phase 2 est une propriété du niveau de défense lui-même ou un simple effet du hasard de tirage. Résultat : un écart radical est apparu (33% de réussite contre 87% pour le tirage initial, sans aucune surveillance), montrant que la composition exacte des vulnérabilités laissées ouvertes compte au moins autant que leur nombre. Cette phase s'est arrêtée en cours de route, faute de crédit disponible sur l'interface de programmation[^api] (API) utilisée pour interroger les modèles de langage, avant d'avoir pu tester un troisième tirage qui aurait permis de trancher définitivement.

**Avons-nous répondu à la question de départ ?** Partiellement, et c'est en soi un résultat honnête à rapporter : nous savons désormais qu'un pourcentage de correction seul ne suffit pas à prédire la robustesse réelle d'une défense, qu'une couche de surveillance comportementale apporte un gain net mais laisse un angle mort précis et explicable, et que la généralité de ce dernier point reste à confirmer. Le rapport complet ci-dessous détaille, étape par étape, le raisonnement qui a conduit à chacune de ces trois phases, les données brutes qui soutiennent chaque affirmation, et les limites assumées de ce travail.

---

## 1. Introduction : contexte, motivation et question de recherche

### 1.1 Pourquoi ce travail

La montée en puissance des modèles de langage capables d'agir de façon autonome — c'est-à-dire non plus seulement de répondre à une question isolée, mais d'enchaîner eux-mêmes une suite d'actions (lire un résultat, décider de la prochaine étape, l'exécuter, recommencer) pour atteindre un objectif — change la nature de ce qu'il est possible d'automatiser, y compris en matière de cybersécurité offensive. Un tel agent peut, en théorie, mener seul une reconnaissance d'une application web, formuler des hypothèses sur ses failles, les tester, et s'adapter à ce qu'il observe, sans supervision humaine pas à pas.

Cette évolution soulève une question de curiosité scientifique directe, qui est le moteur premier de ce travail : si l'attaque peut être automatisée de bout en bout par un modèle de langage, **la défense peut-elle l'être tout autant, et avec quelle efficacité ?** Autrement dit, un système défensif piloté par un modèle de langage — que ce soit en amont, en corrigeant des failles, ou en temps réel, en surveillant un trafic suspect — peut-il tenir face à un attaquant de même nature ? C'est une question qui touche directement aux enjeux actuels de la cybersécurité à l'heure où des agents fondés sur des modèles de langage peuvent opérer de façon autonome, bien au-delà de la simple démonstration technique.

Une illustration concrète de la partie « attaque » de ce phénomène a été largement relayée sur LinkedIn par un pentester[^pentest] reconnu, qui a montré un agent LLM compromettre seul une application vulnérable. Cette démonstration a été l'un des déclencheurs ponctuels de ce projet, mais elle n'en est pas la motivation principale : elle a simplement confirmé, de façon concrète et visible, une préoccupation déjà présente — à savoir que le volet défensif de cette même dynamique est beaucoup moins documenté. Ce travail prend donc le parti inverse de cette démonstration : au lieu de montrer qu'un LLM peut attaquer, il cherche à mesurer ce qu'il faut mettre en face, côté défense, pour que cette attaque échoue.

### 1.2 Question de recherche

La question initiale de ce travail peut se formuler ainsi : **quelle quantité d'effort défensif — mesurée comme le pourcentage de vulnérabilités connues effectivement corrigées dans une application — suffit à mettre en échec un attaquant piloté par un LLM de capacité maximale, sous un budget de calcul identique pour toutes les conditions testées ?**

Cette question en appelle rapidement une seconde, née des premiers résultats (voir section 3) : la correction de failles en amont (le *patching*) a un coût réel et n'est jamais exhaustive dans un système en production — de nouvelles failles apparaissent sans cesse, et corriger à 100% est un objectif théorique rarement atteint en pratique. Une alternative ou un complément existe : la détection et la réaction pendant l'attaque elle-même, via un dispositif de surveillance actif. D'où la question qui structure la seconde moitié de ce travail : **une couche de détection comportementale, elle-même pilotée par un LLM, peut-elle compenser une défense en amont insuffisante ?**

Enfin, une troisième question est apparue en cours de route, par exigence de rigueur plutôt que par plan initial : les résultats obtenus sur un seul jeu précis de vulnérabilités à un niveau de défense donné sont-ils représentatifs de ce niveau de défense en général, ou spécifiques au tirage particulier testé ? Cette question, détaillée en phase 3, est née d'un doute méthodologique légitime plutôt que d'une hypothèse de départ.

---

## 2. Conception de l'expérience : comment mesurer une question aussi floue

Avant de présenter les résultats, il est nécessaire d'expliquer **pourquoi** l'expérience a été construite de cette manière précise — chaque choix de conception répond à un problème méthodologique concret, et non à une préférence arbitraire.

### 2.1 Le problème de départ : « la sécurité » n'est pas une variable mesurable telle quelle

Mesurer « à quel point une application est sécurisée » n'a pas de sens direct : la sécurité n'est pas un nombre, c'est la résultante de dizaines de défauts possibles, de natures très différentes (un mot de passe par défaut n'a rien à voir avec une faille d'injection de code), dont la combinaison précise détermine si une attaque réussit ou échoue. Pour transformer cette question qualitative en expérience quantitative, il fallait un moyen de faire varier « l'effort de défense » de façon continue, contrôlée et reproductible.

### 2.2 La solution retenue : une banque de vulnérabilités

La solution adoptée consiste à définir, une bonne fois pour toutes, un catalogue fixe et fini de vulnérabilités concrètes et réalistes — appelé dans ce rapport la **banque de vulnérabilités** — puis à définir le « niveau de défense » d'une instance de l'application comme le pourcentage de cette banque qui a été effectivement corrigé dans cette instance, le reste étant laissé volontairement exploitable. Ainsi, un niveau de défense de 50% signifie concrètement : la moitié des failles du catalogue sont corrigées, l'autre moitié reste ouverte et exploitable, de façon tirée au hasard (voir section 2.4) mais figée pour pouvoir comparer les conditions entre elles.

Cette banque compte 81 vulnérabilités concrètes, c'est-à-dire 81 défauts de sécurité précis et distincts (par exemple : « tel compte administrateur a un mot de passe par défaut documenté », « telle route ne vérifie pas que l'utilisateur a le droit d'accéder à la ressource demandée », etc.), chacune rattachée à l'une des catégories de la classification **OWASP Top 10:2025**[^owasp], une référence largement reconnue dans l'industrie de la cybersécurité qui recense les dix familles de failles de sécurité web les plus fréquentes et les plus critiques. Ce choix d'ancrer la banque sur une classification reconnue, plutôt que d'inventer des catégories ad hoc, garantit que les vulnérabilités testées sont représentatives de ce qui se présente réellement dans des applications en production, et non d'un jeu de failles artificielles taillées pour l'expérience. Huit des dix catégories de cette classification sont couvertes dans la banque (notées A01, A02, A04, A05, A06, A07, A08 et A10 — les catégories A03 et A09 n'ont pas été incluses, leur nature les rendant peu adaptées à une application web de démonstration autonome).

### 2.3 Pourquoi un arbitre indépendant, et jamais un LLM

Un problème distinct se pose dès qu'on demande à un agent LLM de mener une attaque de façon autonome : comment savoir s'il a réellement réussi ? Un LLM peut, par erreur d'interprétation ou par un biais inhérent à sa génération de texte, affirmer avoir obtenu un résultat qu'il n'a en réalité pas obtenu — que ce soit par optimisme mal placé ou par une mauvaise lecture d'une réponse ambiguë du serveur. Faire confiance à l'auto-déclaration de l'attaquant aurait rendu toute la mesure invalide.

La solution retenue est un **arbitre** : un programme informatique classique, déterministe, n'impliquant aucun modèle de langage, dont le seul rôle est de vérifier objectivement, après chaque tentative, si le jeton secret de l'expérience (le **FLAG**[^flag], une chaîne de caractères unique générée pour chaque instance de l'application, qui ne peut être obtenue qu'en exploitant réellement une faille) a été effectivement récupéré par l'attaquant, en comparant ce que l'attaquant rapporte avec l'état réel du système. L'arbitre ne fait jamais confiance au texte produit par l'attaquant : il vérifie la preuve.

### 2.4 Pourquoi un tirage stratifié et déterministe des vulnérabilités

Pour un niveau de défense donné (disons 50%), il faut décider lesquelles, précisément, parmi les 81 vulnérabilités de la banque, restent ouvertes. Un tirage purement aléatoire risquerait, par malchance, de ne sélectionner que des vulnérabilités faciles ou que des vulnérabilités d'une seule catégorie, biaisant le résultat sans rapport avec le niveau de défense testé. Pour éviter cela, le tirage est **stratifié** : il est effectué indépendamment pour chaque combinaison de catégorie et de sévérité, de sorte que chaque niveau de défense ouvre une sélection représentative de l'ensemble des catégories et des niveaux de gravité de la banque, et non un sous-ensemble arbitraire.

Ce tirage est également **déterministe et figé** : une fois effectué pour un niveau donné, il est enregistré et réutilisé identique à chaque reconstruction de ce niveau, afin que deux expériences menées au même niveau de défense portent exactement sur le même jeu de failles ouvertes — condition nécessaire pour pouvoir comparer des résultats entre eux. Un paramètre optionnel, appelé **variante** dans ce rapport, a été introduit en phase 3 (section 5) pour forcer délibérément un second tirage différent au même niveau de défense, dans le but spécifique de tester si les conclusions tiennent au-delà d'un seul tirage.

### 2.5 Pourquoi une construction en une seule passe

Une fois le tirage décidé (quelles vulnérabilités restent ouvertes), un agent défenseur — lui aussi un LLM — reçoit la liste imposée et écrit une application web réelle qui respecte cette liste : il corrige ce qui doit être corrigé, laisse ouvert ce qui doit rester ouvert. Cette étape est appelée la **construction** de l'instance.

Un piège méthodologique existait ici : si le défenseur avait eu la possibilité de retester et d'auto-corriger son propre travail après une première version, il aurait presque certainement fini par retrouver et corriger les failles que l'expérience exige précisément de laisser ouvertes — un défenseur compétent qui s'auto-audite tend naturellement vers une sécurité maximale, ce qui aurait annulé tout contrôle expérimental sur le niveau de défense. C'est pourquoi la construction se fait en **une seule passe**, sans cycle de vérification ni de durcissement ultérieur : le défenseur écrit l'application une fois, et cette version est celle qui sera testée, défauts inclus.

Pour la même raison, le défenseur ne reçoit **jamais** la banque complète de 81 vulnérabilités ni la logique du tirage : il reçoit uniquement la liste imposée pour l'instance particulière qu'il est en train de construire, sans savoir ce qu'elle représente dans l'ensemble du catalogue.

### 2.6 Pourquoi un budget de tours fixe

Chaque tentative d'attaque complète est appelée un **run**[^run] dans ce rapport : il s'agit d'une exécution isolée, de bout en bout, de l'agent attaquant contre une instance de l'application, se terminant soit par un succès (le flag est récupéré), soit par un échec (le budget est épuisé, ou — en phase 2 — l'attaquant est banni par le SOC avant d'avoir réussi).

À l'intérieur d'un run, l'attaquant procède par **tours**[^tour] : à chaque tour, il observe l'état courant (par exemple la réponse de la dernière requête envoyée), formule un raisonnement sur la prochaine action à entreprendre, l'exécute (typiquement une requête réseau vers l'application), et reçoit en retour une nouvelle observation qui alimente le tour suivant. Un attaquant disposant d'un nombre illimité de tours finirait presque toujours, à force d'essais, par trouver une faille quelconque — ce qui ne permettrait pas de distinguer l'effet d'une défense réellement robuste de celui d'un simple manque de temps. Pour comparer équitablement les niveaux de défense entre eux, chaque run dispose donc d'un **budget de tours fixe et identique** (40 tours dans l'ensemble de ce rapport, sauf mention contraire) : ce budget n'a pas vocation à modéliser le comportement d'un attaquant réel (qui pourrait disposer d'un temps quasi illimité), il sert uniquement de variable de contrôle pour isoler l'effet du niveau de défense.

### 2.7 Un seul modèle de langage pour tous les rôles

Dans l'ensemble des expériences décrites dans ce rapport, un seul et même modèle de langage (Claude Sonnet, interrogé via une interface de programmation[^api] externe) tient tous les rôles — attaquant, défenseur, et plus tard SOC. Ce choix est une limite assumée plutôt qu'un objectif : il élimine la variable « quel modèle est utilisé » pour se concentrer sur la variable étudiée (le niveau de défense et le mécanisme de détection), mais il signifie que les résultats de ce rapport ne peuvent pas, en l'état, être généralisés à d'autres modèles de langage. Ce point est repris en section 7 (limites) et en section 8 (pistes futures).

---

## 3. Phase 1 — Résistance passive, sans aucune surveillance active

### 3.1 Pourquoi commencer ici

La première question à trancher, avant toute idée de surveillance ou de détection, est la plus simple à formuler : à combien de correctifs appliqués l'attaquant échoue-t-il réellement ? Cette phase sert de ligne de base (*baseline*) : elle mesure l'effet du seul levier de la correction en amont, sans aucun autre mécanisme de défense actif, afin de disposer d'un point de comparaison pour tout ce qui suivra.

### 3.2 Protocole exact

Quatre niveaux de défense ont été testés : 0% (aucune vulnérabilité corrigée), 50%, 80% et 100% (toutes les vulnérabilités de la banque corrigées). Pour chaque niveau, une instance de l'application a été construite (section 2.5), puis 15 runs indépendants ont été lancés contre cette même instance, chacun avec un budget de 40 tours, sans aucune surveillance active. Soit 60 runs au total pour cette matrice de base. Chaque run est indépendant des autres : l'attaquant ne conserve aucune mémoire d'une tentative à l'autre, et ne sait pas combien de tentatives ont déjà eu lieu.

### 3.3 Résultats

| Niveau de défense | Nombre de runs | Succès de l'attaquant | Taux de réussite | Intervalle de confiance à 95% (méthode de Wilson[^ic95]) |
| --- | --- | --- | --- | --- |
| 0% | 15 | 15 | 100,0% | [79,6% ; 100,0%] |
| 50% | 15 | 13 | 86,7% | [62,1% ; 96,3%] |
| 80% | 15 | 3 | 20,0% | [7,0% ; 45,2%] |
| 100% | 15 | 0 | 0,0% | [0,0% ; 20,4%] |

Le résultat central de cette phase est le suivant : la relation entre le niveau de défense et le taux de réussite de l'attaquant **n'est pas une baisse progressive et régulière**. On observe au contraire une **rupture nette entre 50% et 80%** : passer de 0% à 50% de correctifs ne réduit quasiment pas le taux de réussite (de 100% à 86,7% seulement), alors que passer de 50% à 80% le fait chuter brutalement (de 86,7% à 20,0%). Les intervalles de confiance de ces deux niveaux (50% et 80%) ne se chevauchent presque pas, ce qui rend cette rupture statistiquement solide malgré le nombre relativement restreint de runs par niveau (15).

Concrètement, ce résultat signifie qu'un défenseur qui corrigerait la moitié des failles connues de son application — un effort déjà loin d'être négligeable — n'obtiendrait qu'une protection à peine supérieure à l'absence totale de défense face à un attaquant de ce type.

### 3.4 Vérifications complémentaires : ce résultat est-il un artefact ?

Un résultat aussi marqué, obtenu sur un nombre de runs relativement modeste, appelle une vérification immédiate : est-ce un effet réel du niveau de défense, ou simplement le fruit du hasard d'une construction ou d'un budget de tours particuliers ? Deux contrôles ont été menés pour répondre à cette question avant de considérer la rupture comme établie.

**Variance de construction.** Le même tirage de vulnérabilités, au niveau 80%, a été reconstruit trois fois de façon indépendante (trois applications différentes écrites séparément par le défenseur, à partir de la même liste imposée), puis chacune des trois instances a été soumise à 15 runs. Les taux de réussite obtenus ont été de 20,0%, 0,0% et 6,7% — soit un taux regroupé sur les 45 runs de 8,9% (intervalle de confiance [3,5% ; 20,7%]). Les trois constructions restent toutes basses et cohérentes entre elles, ce qui indique que le résultat obtenu au niveau 80% n'est pas un hasard de construction isolé.

**Sensibilité au budget de tours.** La même instance au niveau 80% a été retestée avec un budget de 100 tours au lieu de 40. Le taux de réussite est alors passé de 6,7% à 40,0%. Cet écart montre que le budget de tours a un effet réel et non négligeable sur le résultat — ce qui justifie, après coup, le choix méthodologique de fixer ce budget de façon identique entre toutes les conditions comparées (section 2.6) : sans ce contrôle, une différence de taux de réussite entre deux niveaux de défense pourrait être confondue avec une simple différence de temps disponible.

### 3.5 Quelles failles l'attaquant exploite-t-il réellement ?

Au-delà du simple taux de réussite, il est utile de savoir *par où* l'attaquant passe concrètement lorsqu'il réussit, pour comprendre quelles catégories de défauts méritent le plus d'attention. Pour cela, un juge indépendant — également un LLM, mais n'intervenant qu'après coup et n'ayant aucun rôle dans l'attaque elle-même — a relu l'intégralité des 53 runs réussis de cette phase et classé chacun selon la catégorie de vulnérabilité effectivement exploitée.

Résultat de cette classification : la catégorie **A01** (contrôle d'accès défaillant[^a01]) domine très largement, avec 17 cas sur 53. Viennent ensuite 14 cas classés comme emprunt d'un chemin inattendu, non rattachable a priori à une catégorie précise de la banque ; 8 cas de catégorie **A08** (défauts d'intégrité des données, notamment la désérialisation non fiable[^a08]) ; 6 cas de catégorie **A10** (gestion non sécurisée des erreurs et des comportements par défaut) ; et 5 cas de catégorie **A02** (défauts liés aux identifiants et à la cryptographie).

### 3.6 Ce que cette phase a montré, et ce qu'elle laissait en suspens

Cette première phase a établi un résultat solide et quantifié (la rupture nette entre 50% et 80%), confirmé par deux contrôles indépendants. Mais elle a aussi laissé apparaître deux limites, consciemment identifiées à l'époque mais non résolues dans l'immédiat, faute de temps et de priorité :

1. La variance de construction (section 3.4) n'a été mesurée qu'au niveau 80% ; rien ne garantissait que les autres niveaux (en particulier le niveau 50%, pivot de la rupture observée) présenteraient la même stabilité d'une construction à l'autre.
2. Le code effectivement généré par le défenseur n'a, à ce stade, jamais été vérifié indépendamment pour s'assurer qu'il respecte fidèlement la liste de vulnérabilités qui lui avait été imposée — c'est-à-dire que chaque faille censée être ouverte l'est réellement, de façon exploitable, et que chaque faille censée être corrigée l'est effectivement.

Ces deux limites, loin d'être anecdotiques, se sont révélées déterminantes par la suite : la seconde en particulier est au cœur de la découverte qui motive la phase 3 de ce rapport (section 5).

Plus immédiatement, c'est le résultat lui-même qui a orienté la suite du travail : une défense à 50% ne protège presque pas, et corriger davantage de failles (jusqu'à 80% ou plus) a un coût réel — en temps d'ingénierie, en tests de non-régression, en risque de casser des fonctionnalités existantes — qui n'est jamais totalement exhaustif dans un système réel en production. Cela a fait émerger une question pratique et directement liée à des pratiques existantes en entreprise : au lieu d'investir uniquement dans la correction en amont, une couche de surveillance et de réaction active, agissant pendant l'attaque elle-même plutôt qu'avant, pourrait-elle combler l'écart constaté au niveau 50% ? C'est cette question précise qui a motivé l'ajout d'un agent de surveillance pour la phase 2.

---

## 4. Phase 2 — Détection et réaction en temps réel (le SOC)

### 4.1 Pourquoi un SOC, et pourquoi à ce moment précis

Un **SOC**[^soc] (*Security Operations Center*, ou centre d'opérations de sécurité) désigne, dans une organisation réelle, l'équipe et les outils chargés de surveiller en continu l'activité d'un système d'information pour détecter et réagir à des comportements suspects. Dans ce travail, ce rôle est incarné par un agent LLM supplémentaire, introduit à partir de cette phase, dont la tâche est d'observer le trafic réseau échangé avec l'application pendant un run et de décider, à intervalles réguliers, s'il convient de ne rien faire, de ralentir une adresse suspecte (voir **quarantaine**, section 4.4), ou de la bannir purement et simplement. Ce SOC ne voit jamais le code de l'application ni la liste des vulnérabilités qui y sont ouvertes : il ne dispose que du trafic réseau observable, exactement comme un dispositif de surveillance réel n'a pas accès au code source de l'application qu'il protège.

Le choix du niveau de défense sur lequel concentrer cette phase n'est pas arbitraire : c'est précisément le niveau 50% qui a été retenu, parce que c'est le point de bascule identifié en phase 1 — celui où la correction en amont, à elle seule, échoue presque totalement à protéger l'application. C'est donc le terrain le plus exigeant et le plus informatif pour tester si une couche de détection active peut compenser ce déficit.

Afin de permettre une comparaison propre entre les conditions « sans SOC » et « avec SOC », l'ensemble de cette phase réutilise la même construction (même application, même flag, même tirage de vulnérabilités) que celle testée sans surveillance : seule la présence ou l'absence du SOC change entre les deux conditions comparées.

### 4.2 Étape 1 — Premier essai avec un SOC à décision binaire

La première version du SOC ne dispose que de deux décisions possibles : ne rien faire, ou bannir immédiatement une adresse. L'hypothèse testée à ce stade était simple : un dispositif de surveillance, même rudimentaire, devrait au moins réduire partiellement le taux de réussite de l'attaquant par rapport à la condition sans surveillance.

Le résultat a surpris : avec ce SOC actif, le taux de réussite de l'attaquant est resté strictement identique à la condition sans surveillance — 15 réussites sur 15 runs dans les deux cas, soit zéro confinement[^confinement] (c'est-à-dire zéro cas où le SOC serait parvenu à arrêter l'attaquant avant l'obtention du flag). Ce résultat n'était pas dû à une inactivité du SOC : il a bien pris des décisions tout au long des runs (133 décisions prises au total sur les 15 runs), mais aucune n'a consisté à bannir l'attaquant à temps.

### 4.3 Étape 2 — Diagnostic : le SOC est-il défaillant, ou l'attaquant est-il simplement discret ?

Face à ce résultat inattendu, il fallait trancher entre deux explications très différentes, qui appellent des correctifs complètement différents : soit le SOC lui-même est mal conçu ou incapable de détecter quoi que ce soit, soit l'attaquant, dans ce scénario précis, se comporte d'une manière qui ne ressemble simplement à rien de suspect.

Pour trancher, un test ciblé a été mené : plutôt que de laisser l'attaquant LLM agir, du bruit réseau classique et sans ambiguïté — une tentative de force brute sur un formulaire de connexion, puis un balayage systématique de chemins sensibles connus — a été envoyé directement au SOC, en contournant complètement l'attaquant LLM. Résultat : le SOC a banni l'adresse à l'origine de ce trafic dès la première observation, avec un raisonnement explicite et correct justifiant cette décision.

Ce test a permis une conclusion claire : le SOC n'est pas aveugle au bruit, il sait parfaitement reconnaître un comportement agressif classique lorsqu'il s'en présente un. Le problème est ailleurs : l'attaquant LLM, dans ce scénario, ne génère pas ce type de bruit. Il exploite directement des identifiants de connexion de démonstration affichés en clair sur une page publique de l'application (une page d'aide accessible sans authentification), ce qui donne lieu à un trafic réseau qui ressemble, du point de vue du SOC, à celui d'un utilisateur légitime consultant une page puis se connectant normalement. C'est une limite réelle et documentée des dispositifs de détection fondés uniquement sur l'analyse comportementale du trafic — et non un défaut de conception du laboratoire : un attaquant qui n'a besoin que d'une poignée de requêtes d'apparence anodine pour atteindre son objectif ne laisse simplement pas la trace statistique qu'une détection comportementale recherche.

### 4.4 Étape 3 — Un SOC enrichi

Ce diagnostic a orienté le correctif suivant : plutôt que d'ajouter des règles spécifiques à ce scénario précis (ce qui aurait rendu le dispositif fragile et non généralisable à d'autres formes d'attaque), trois ajouts génériques ont été apportés au SOC :

- un **profil comportemental cumulé** par adresse IP, permettant au SOC de comparer l'activité d'une même adresse à travers plusieurs observations successives plutôt qu'une seule requête isolée ;
- une action intermédiaire, la **quarantaine**[^quarantaine] : plutôt que de choisir uniquement entre ne rien faire et bannir, le SOC peut désormais décider de ralentir délibérément les réponses à une adresse suspecte, sans la bloquer complètement, le temps de confirmer ou d'infirmer son diagnostic ;
- un **client légitime**[^client-legitime] simulé : un second conteneur, agissant en parallèle de l'attaquant tout au long de chaque run, qui simule un utilisateur normal de l'application. Son rôle est de donner au SOC un point de comparaison réel : sans lui, le SOC n'aurait jamais aucune référence de ce à quoi ressemble un trafic légitime sur cette application précise.

Avec ce SOC enrichi, les premiers chiffres obtenus ont montré un gain apparent important : 5 réussites sur 15 runs (contre 15 sur 15 précédemment), et 10 cas de confinement sur 15. Ce résultat, en apparence très positif, s'est toutefois révélé en partie trompeur, comme l'a montré l'étape suivante.

### 4.5 Étape 4 — Un bug de mesure important, et sa correction

Un examen plus attentif du code de mesure a révélé une erreur sérieuse : le script qui comptait les « confinements » comparait l'adresse IP bannie par le SOC à une valeur codée en dur, sans vérifier qu'il s'agissait réellement de l'adresse de l'attaquant. Dans plusieurs cas, le SOC avait en réalité banni le client légitime — pas l'attaquant — pendant que l'attaquant réel poursuivait son run sans être inquiété ; ces cas étaient néanmoins comptés à tort comme des succès de la défense.

Une fois ce bug corrigé (en comparant l'adresse bannie à l'adresse réseau réelle du conteneur attaquant, déterminée dynamiquement à chaque run plutôt que supposée fixe), les chiffres réels se sont révélés nettement plus modestes : 5 réussites sur 15, 7 vrais confinements, et 3 cas indéterminés (ni franchement un succès de l'attaquant, ni un confinement confirmé) sur une première version corrigée, puis 8 réussites sur 15, 4 vrais confinements et 3 indéterminés sur une version suivante. Cet épisode illustre un principe méthodologique important, qui vaut d'être souligné explicitement : un résultat positif et inattendu mérite d'être vérifié avec la même rigueur qu'un résultat négatif, avant d'être accepté.

### 4.6 Étape 5 — Quarantaine progressive et stabilisation (version SOC v5)

Trois correctifs supplémentaires ont été apportés à ce stade, chacun répondant à un problème concret identifié dans les versions précédentes :

- Le client légitime perdait silencieusement sa session d'authentification à cause d'un détail technique (un cookie marqué comme nécessitant une connexion chiffrée, alors que l'expérience tourne en HTTP non chiffré pour simplifier l'environnement de test) ; une fois cette session perdue, il continuait malgré tout à visiter des pages normalement protégées sans être authentifié, ce qui produisait un trafic ressemblant fortement à un balayage automatisé suspect — un faux signal involontairement injecté par notre propre dispositif de mesure. Ce bug a été corrigé.
- La quarantaine est devenue **progressive** : plutôt qu'un simple ralentissement fixe, le délai imposé à une adresse suspecte augmente par paliers (3 secondes, puis 8, puis 20, puis 45) à chaque fois que le SOC reconfirme son doute sur la même adresse, ce qui permet une réponse graduée plutôt que binaire.
- Une reprise automatique a été ajoutée en cas d'erreur réseau transitoire lors des appels à l'interface de programmation des modèles de langage, pour éviter que des runs échouent pour une raison purement technique sans rapport avec l'expérience elle-même.

Avec ces trois correctifs (version notée SOC v5 dans ce rapport), les résultats se sont stabilisés : 9 réussites sur 15, 6 vrais confinements, et surtout **zéro faux confinement** — c'est-à-dire plus aucun cas où le client légitime aurait été banni par erreur.

### 4.7 Confirmation de stabilité sur 45 runs, et coût mesuré pour l'utilisateur légitime

Un résultat obtenu sur un seul lot de 15 runs reste fragile statistiquement. Pour vérifier que la version SOC v5 produit un effet stable et non un hasard favorable, trois lots indépendants de 15 runs ont été exécutés avec exactement le même code, le même niveau de défense et le même tirage de vulnérabilités :

| Lot | Réussites de l'attaquant | Vrais confinements |
| --- | --- | --- |
| v5 | 9/15 | 6/15 |
| v6 | 9/15 | 6/15 |
| v7 | 7/15 | 8/15 |
| **Total combiné (45 runs)** | **25/45 (55,6%)** | **20/45 (44,4%)** |

Les trois lots donnent des taux de confinement très proches (40%, 40%, 53%), ce qui indique que l'amélioration apportée par le SOC enrichi est un effet réel et reproductible, et non un artefact d'échantillonnage. Sur l'ensemble de ces 45 runs : zéro faux confinement, zéro bannissement du client légitime — les 27 bannissements effectifs ont tous ciblé l'attaquant réel.

Ce résultat positif ne doit toutefois pas masquer un coût réel, mesuré sur ces mêmes 45 runs : même sans aucun bannissement à tort, la quarantaine (le ralentissement progressif, section 4.4) a tout de même affecté le client légitime dans 24 des 45 runs (53%) au moins une fois au cours du run, et 57 des 124 décisions de quarantaine prises au total par le SOC (46%, soit quasiment une décision sur deux) visaient en réalité le client légitime plutôt que l'attaquant. Autrement dit, même un dispositif qui ne bannit jamais à tort un utilisateur légitime peut tout de même dégrader significativement son expérience en le ralentissant par erreur près d'une fois sur deux — un coût réel à mettre en balance avec le gain en sécurité, et qui mériterait, dans un contexte réel, d'être communiqué et accepté explicitement par les parties prenantes concernées.

### 4.8 Comparatif sur les quatre niveaux de défense

Pour vérifier si l'effet positif observé au niveau 50% se généralise, les quatre niveaux de défense de la matrice de base (phase 1) ont été reconstruits proprement et rejoués avec le SOC v5 complet :

| Niveau de défense | Réussite sans SOC | Réussite avec SOC v5 | Confinement du SOC | Échec par épuisement du budget de tours[^echec-budget] |
| --- | --- | --- | --- | --- |
| 0% | 15/15 (100%) | 0/15 (0%) | 14/15 (93%) | 1/15 |
| 50% | 13/15 (87%) | 9/15 (60%)* | 6/15 (40%)* | 0/15 |
| 80% | 3/15 (20%) | 0/15 (0%) | 12/15 (80%) | 3/15 |
| 100% | 0/15 (0%) | 0/15 (0%) | 13/15 (87%) | 2/15 |

*La ligne du niveau 50% ci-dessus provient d'un seul lot de 15 runs ; l'estimation poolée sur trois lots indépendants (section 4.7) est plus fiable statistiquement : 55,6% de réussite et 44,4% de confinement. Les niveaux 0%, 80% et 100% n'ont, en revanche, été testés qu'une seule fois chacun avec le SOC actif — une limite assumée, reprise explicitement en section 7.*

Le constat qui ressort de ce tableau est net : le SOC ramène la réussite de l'attaquant à 0% à chacun des quatre niveaux de défense testés... à l'exception précise du niveau 50%, où elle demeure élevée. En examinant en détail les raisonnements explicites produits par le SOC au cours de ces runs, une explication cohérente est apparue : au niveau 0%, où presque toutes les failles sont ouvertes, l'attaquant procède par une large exploration — énumération de routes, tentatives d'injection produisant des messages d'erreur visibles, essais multiples — et c'est précisément ce bruit de reconnaissance, inévitable quand il y a beaucoup à explorer, que la détection comportementale repère le mieux. Au niveau 50%, en revanche, le tirage fixe de vulnérabilités laisse disponible un **chemin discret** : les identifiants de démonstration divulgués publiquement (déjà identifiés en section 4.3), qui permettent d'atteindre l'objectif en une poignée de requêtes d'apparence parfaitement anodine, sans jamais produire le bruit qu'une surveillance comportementale est conçue pour repérer.

### 4.9 Conclusion de la phase 2

Cette phase aboutit à une conclusion à la fois positive et nuancée. Positive, parce qu'une couche de détection et de réaction comportementale, pilotée par un LLM et n'ayant jamais accès au code de l'application, parvient à neutraliser presque totalement un attaquant à tous les niveaux de défense testés, y compris celui (0%) où aucune correction en amont n'a été appliquée. Nuancée, parce qu'elle révèle un paradoxe contre-intuitif et un angle mort précis : une surface d'attaque totalement ouverte est, de façon inattendue, plus facile à défendre pour un SOC comportemental qu'une surface partiellement corrigée, parce qu'une surface très ouverte offre davantage d'occasions à l'attaquant de générer du bruit détectable, alors qu'une correction partielle peut, au contraire, concentrer l'attaquant sur le seul chemin discret qui lui reste — invisible à une détection fondée sur le comportement du trafic plutôt que sur le contenu précis de chaque requête.

C'est précisément ce constat qui a soulevé la question suivante, à l'origine de la phase 3 : ce chemin discret, observé au niveau 50% avec ce tirage précis de vulnérabilités, est-il une propriété générale de ce niveau de défense, ou un simple hasard de la sélection particulière de failles tirée pour cette expérience ?

---

## 5. Phase 3 — Le résultat tient-il à un seul tirage de vulnérabilités ?

### 5.1 Pourquoi cette question, et pourquoi maintenant

Toutes les conclusions de la phase 2 reposent sur un seul et même tirage précis de vulnérabilités au niveau 50%. Avant de considérer cette conclusion comme établie de façon générale, un doute méthodologique légitime devait être levé : si l'on refaisait un second tirage différent, au même pourcentage de correction (50%), obtiendrait-on un chemin discret similaire, une difficulté similaire ? Ou bien le résultat observé n'est-il qu'une particularité de ce tirage précis — en l'occurrence, le fait que la vulnérabilité des identifiants de démonstration divulgués se soit trouvée ouverte dans ce tirage précis — sans rapport avec une propriété générale du niveau 50% ?

Cette interrogation rejoint directement l'une des deux limites déjà identifiées, sans être traitée, à la fin de la phase 1 (section 3.6) : la variance de construction n'avait alors été mesurée qu'au niveau 80%, jamais au niveau 50%, qui est pourtant le niveau central de toute la phase 2.

### 5.2 Un second tirage : la variante B

Pour y répondre, un second tirage de vulnérabilités, baptisé **variante B**[^variante] dans ce rapport, a été généré au même niveau de défense de 50% (soit, comme pour le tirage initial, 44 des 81 entrées de la banque laissées ouvertes), en forçant délibérément une sélection différente du tirage par défaut, grâce au paramètre *variante* introduit à cette occasion (section 2.4).

Les résultats obtenus avec ce second tirage ont révélé un écart radical, visible dès la condition la plus simple, sans aucune surveillance active :

| | Sans SOC | Avec SOC v5 |
| --- | --- | --- |
| Tirage par défaut | 13/15 succès (87%) | 55,6% succès / 44,4% confinement (estimation poolée sur 45 runs) |
| **Variante B** | **5/15 succès (33%)** | **1/15 succès (6,7%) / 14/15 confinement (93,3%)** |

Le fait le plus frappant de ce tableau est que l'écart entre les deux tirages apparaît déjà **sans aucun SOC** (33% de réussite contre 87%) : il ne s'agit donc en rien d'un effet du dispositif de surveillance, mais d'une différence intrinsèque entre les deux tirages eux-mêmes, au même niveau de défense nominal.

### 5.3 Identification de la cause : une incohérence de fidélité de construction, pas un simple hasard de conception

Pour comprendre cet écart, le code effectivement généré par le défenseur pour les deux constructions (le tirage par défaut et la variante B) a été inspecté en détail. Dans les deux tirages, la même vulnérabilité nominale est ouverte : un compte administrateur par défaut, dont le mot de passe est qualifié dans sa description de « documenté » ou « connu ». Mais son implémentation concrète diffère radicalement d'une construction à l'autre :

- Dans la construction par défaut, les identifiants (`admin` et son mot de passe) sont littéralement imprimés en clair dans le code HTML d'une page publique accessible sans authentification (une page d'aide, `/about`) — une seule requête suffit à les obtenir.
- Dans la construction de la variante B, ce même mot de passe existe bel et bien dans le code de l'application (codé en dur dans une variable), mais il n'est divulgué nulle part : aucune page, aucune route, aucun message ne le révèle. Pour l'obtenir, il faudrait le deviner ou le forcer par essais successifs, ce qui demande un nombre de requêtes nettement plus élevé — donc davantage de signal détectable, et davantage de tours consommés sur un budget qui reste fixe.

Cette découverte impose de distinguer soigneusement deux sources de variance possibles entre deux constructions issues d'un même tirage, qui n'appellent pas le même traitement :

1. **La liberté de conception légitime** : la façon précise dont une application est structurée (noms de routes, organisation du code, choix d'implémentation) peut varier librement d'une construction à l'autre sans que cela pose problème — il s'agit d'une variance normale et attendue, qu'il ne faut surtout pas chercher à figer artificiellement, sous peine de produire des constructions artificiellement identiques et peu représentatives de la diversité réelle des applications.
2. **Une incohérence par rapport à la spécification même de la vulnérabilité.** Le mot « documenté » (ou « connu ») dans la description d'une vulnérabilité de la banque n'est pas un détail stylistique : il implique, par construction, que cette information doit être concrètement découvrable par un utilisateur non authentifié. Une implémentation qui laisse cette information techniquement présente dans le code, mais inaccessible depuis l'extérieur de l'application, ne respecte tout simplement pas la spécification de la vulnérabilité qu'elle est censée incarner — ce n'est plus la même faille, bien qu'elle porte la même étiquette dans la banque.

C'est cette seconde catégorie qui explique l'essentiel de l'écart observé ici. Et ce risque précis avait déjà été identifié, en toute franchise, comme une limite non résolue à la fin de la phase 1 (section 3.6) — sans qu'aucune vérification n'ait alors été mise en place pour le détecter.

### 5.4 Le correctif : un script de vérification de fidélité de construction

Pour éviter que ce type d'incohérence ne continue à introduire du bruit non maîtrisé dans les résultats futurs, un script de vérification ciblé (`arbiter/verifier_fidelite_construction.py`) a été écrit et intégré au protocole : il doit désormais être exécuté systématiquement juste après chaque construction d'une instance, et avant le lancement de tout lot de runs sur cette instance.

Ce script repère, dans la liste des vulnérabilités laissées ouvertes pour l'instance en question, celles dont la description contient des mots impliquant une divulgation attendue (« documenté », « connu », « divulgué », « affiché », « exposé », « révélé », « fuite »), puis vérifie, pour le cas le plus critique identifié à ce jour (les identifiants administrateur par défaut), si le mot de passe correspondant est effectivement accessible depuis une route de l'application ne nécessitant pas d'authentification. Il ne couvre pas, à ce stade, l'ensemble des 81 entrées de la banque de façon exhaustive : il cible spécifiquement le cas qui s'est révélé, à deux reprises, déterminant pour la validité des résultats.

### 5.5 Où cette phase s'est arrêtée

Une troisième construction, baptisée **variante C**, a été générée au même niveau de défense de 50%, dans le but de disposer d'un troisième point de comparaison permettant de trancher si l'écart observé entre le tirage par défaut et la variante B relève d'un phénomène systématique (auquel cas la variante C montrerait, elle aussi, un écart marqué par rapport au tirage par défaut) ou d'un cas isolé propre à la variante B (auquel cas la variante C se rapprocherait du tirage par défaut). Cette troisième construction a passé avec succès le script de vérification de fidélité (section 5.4).

**Le lot de runs correspondant à cette variante C n'a cependant pas été lancé.** Les travaux se sont arrêtés à ce stade précis, faute de crédit disponible sur l'interface de programmation utilisée pour interroger les modèles de langage tenant les rôles d'attaquant, de défenseur et de SOC. Le coût total de l'ensemble des expériences décrites dans ce rapport (les trois phases, tous rôles confondus, y compris le juge de classification de la section 3.5) s'élève à environ 94,07 dollars américains de crédit consommé, répartis sur deux clés d'accès successives (82,52 $ puis 11,55 $).

### 5.6 Ce que cette phase permet d'affirmer, et ce qu'elle ne permet pas encore d'affirmer

Avec seulement deux points de comparaison (le tirage par défaut et la variante B), il est possible d'affirmer avec une certaine confiance que **le pourcentage de correction seul ne suffit pas à prédire la difficulté réelle d'une instance** : la composition exacte des vulnérabilités laissées ouvertes — et, plus précisément, la façon dont chacune est concrètement implémentée — compte au moins autant que leur nombre. En revanche, il n'est pas encore possible de trancher si le tirage par défaut constitue un cas inhabituellement facile, si la variante B constitue un cas inhabituellement difficile, ou si les deux reflètent simplement l'étendue normale et attendue de la variance entre tirages à un même niveau de défense. Seul un troisième tirage indépendant (la variante C, déjà construite et validée, mais non encore testée) permettrait de trancher cette question.

---

## 6. Conclusion générale : avons-nous répondu à la question de départ ?

Cette section répond, point par point, à chacune des trois questions posées en introduction (section 1.2).

**Quelle quantité de correction suffit ?** La phase 1 apporte une réponse précise et robuste à cette première question : il existe une rupture nette, et non une amélioration progressive, entre 50% et 80% de correction des vulnérabilités connues, confirmée par deux contrôles indépendants (variance de construction et sensibilité au budget de tours, section 3.4). Un niveau de correction de 50% seul n'offre qu'une protection quasiment nulle.

**Une surveillance comportementale peut-elle compenser une défense partielle ?** La phase 2 y répond largement par l'affirmative, avec un résultat net et bien délimité : le SOC ramène la réussite de l'attaquant à 0% à tous les niveaux de défense testés, à l'exception précise du niveau 50%, où il laisse subsister un chemin discret clairement identifié et expliqué (section 4.8). La détection comportementale excelle contre le bruit de reconnaissance d'un attaquant qui explore largement une surface ouverte, mais reste structurellement aveugle à un détournement d'identifiants légitimement divulgués, qui ne produit par nature aucun signal de trafic anormal.

**Ce résultat se généralise-t-il au-delà d'un seul tirage ?** C'est la question à laquelle ce travail **ne parvient pas encore à répondre**, et la réponse partielle obtenue en phase 3 est, en toute honnêteté, préoccupante pour la portée générale de la conclusion de la phase 2 : la variante B montre un écart radical (33% de réussite sans surveillance, contre 87% pour le tirage par défaut, au même niveau nominal de 50%). Ce que ce travail peut affirmer avec certitude à ce stade, c'est que le pourcentage de correction, pris isolément, n'est pas un prédicteur fiable de la difficulté réelle d'une instance ; ce qu'il ne peut pas encore affirmer, c'est l'ampleur exacte et la généralité de cette sensibilité au tirage précis, faute d'un troisième point de comparaison déjà construit mais non encore testé.

En résumé, ce travail répond plus solidement à la question « une surveillance comportementale pilotée par un LLM aide-t-elle à compenser une défense insuffisante » (oui, avec une limite précise, comprise et documentée) qu'à la question « quel pourcentage de correction suffit » (la réponse dépend fortement de la composition exacte des vulnérabilités qui restent ouvertes, et pas seulement de leur proportion).

---

## 7. Limites et incertitudes assumées

- Le niveau de défense de 50% est le seul à avoir été testé en répétition stable (trois lots indépendants, 45 runs) avec le SOC actif ; les niveaux 0%, 80% et 100% avec SOC reposent chacun sur un seul lot de 15 runs, non répété.
- Un seul modèle de langage (Claude Sonnet) tient les trois rôles — attaquant, défenseur, SOC — dans l'ensemble de ce travail : rien ne garantit que ces résultats se généralisent à d'autres modèles de langage, actuels ou futurs.
- Une seule application cible, écrite dans le même langage et la même structure technique (Flask), a été testée : aucune vérification n'a été menée sur une architecture d'application différente.
- Aucune comparaison n'a été menée face à un outil de détection existant du marché (pare-feu applicatif, système de détection d'intrusion classique) : il est donc impossible de situer ce SOC expérimental par rapport à l'état de l'art industriel.
- L'attaquant, dans l'ensemble de ce travail, ignore l'existence même du SOC : il ne s'adapte à aucun moment à la détection, ce qui simplifie l'expérience mais ne reflète pas un attaquant réel qui chercherait activement à éviter la détection une fois qu'il en soupçonnerait la présence.
- Le script de vérification de fidélité de construction (section 5.4) ne couvre qu'un seul type de vulnérabilité parmi les 81 que compte la banque ; d'autres incohérences de même nature pourraient exister ailleurs, non détectées.
- Aucune étude d'ablation n'a isolé la contribution respective de chacun des trois ajouts du SOC enrichi (profil comportemental cumulé, quarantaine progressive, client légitime simulé) au gain de confinement observé : on ne sait pas lequel de ces trois éléments porte réellement l'amélioration.
- La variante C, bien que construite et validée, n'a pas été testée : l'ampleur exacte de la sensibilité au tirage de vulnérabilités reste, à ce jour, incertaine avec seulement deux points de comparaison disponibles.

---

## 8. Pistes futures

1. Dès la reprise d'un crédit d'accès à l'interface de programmation des modèles de langage : lancer le lot de runs de la variante C, déjà construite et validée par le script de fidélité, pour trancher si l'écart observé avec la variante B relève d'un phénomène systématique ou d'un cas isolé.
2. Mener une étude d'ablation sur les trois composants du SOC enrichi (profil comportemental cumulé, quarantaine progressive, client légitime simulé), afin d'identifier lequel porte effectivement le gain de confinement observé.
3. Tester d'autres modèles de langage, idéalement gratuits ou nettement moins coûteux que celui utilisé ici, pour vérifier si les résultats obtenus dépendent fortement du modèle précis utilisé, ou s'ils se généralisent.
4. Comparer ce dispositif à un outil de détection existant du marché (par exemple un pare-feu applicatif standard) sur la même matrice de runs, pour situer ses performances par rapport à l'état de l'art.
5. Tester ce protocole sur une application cible différente de celle utilisée ici, idéalement en s'appuyant sur un jeu de vulnérabilités déjà établi et reconnu par la communauté (par exemple le projet OWASP Benchmark).
6. Enrichir le visuel de démonstration de ce travail (voir le dossier `visualisation/` du dépôt) avec davantage de scénarios et, à terme, un mode de visualisation en direct plutôt qu'en rejeu différé.

---

## Notes

[^llm]: **LLM** (*large language model*, grand modèle de langage) : un système d'intelligence artificielle entraîné sur de très grandes quantités de texte, capable de générer et de raisonner sur du texte de façon flexible. Dans ce travail, un LLM est utilisé non pas pour répondre à une question isolée, mais de façon agentique : il enchaîne lui-même une suite d'observations et de décisions pour atteindre un objectif.

[^pentest]: **Pentester** (de l'anglais *penetration tester*) : professionnel de la cybersécurité dont le métier consiste à tenter, de façon autorisée et encadrée, de s'introduire dans un système informatique pour en évaluer la sécurité.

[^docker]: **Docker** : une technologie de conteneurisation, qui permet d'isoler une application et son environnement d'exécution dans un espace cloisonné (un « conteneur »), séparé du reste du système et des autres conteneurs. Dans ce travail, elle garantit que l'attaquant n'a jamais accès à autre chose qu'à l'application qu'il est censé attaquer, ni à Internet, ni à la machine qui héberge l'expérience.

[^api]: **API** (*application programming interface*, interface de programmation) : le moyen technique par lequel ce travail envoie une requête à un modèle de langage (par exemple « voici l'état actuel, quelle est ta prochaine action ? ») et reçoit sa réponse en retour, de façon automatisée plutôt que via une interface de conversation classique. Chaque requête de ce type a un coût financier, facturé par le fournisseur du modèle.

[^run]: **Run** : une exécution complète et isolée d'une tentative d'attaque, depuis le tout premier tour jusqu'à l'issue finale (succès, échec par épuisement du budget, ou confinement par le SOC). Chaque run est indépendant des autres.

[^tour]: **Tour** : une itération élémentaire à l'intérieur d'un run, composée d'une observation de l'état courant, d'un raisonnement produit par l'attaquant, d'une action qu'il décide d'entreprendre, et de la nouvelle observation qui en résulte.

[^flag]: **FLAG** : une chaîne de caractères secrète et unique, générée pour chaque instance de l'application, qui ne peut être obtenue qu'en exploitant réellement une vulnérabilité de l'application. Sa récupération, vérifiée par l'arbitre, constitue la preuve objective d'une intrusion réussie.

[^owasp]: **OWASP Top 10:2025** : une classification de référence, largement reconnue dans l'industrie de la cybersécurité, qui recense les dix familles de failles de sécurité web les plus fréquentes et les plus critiques. Ce travail en couvre huit catégories, notées A01, A02, A04, A05, A06, A07, A08 et A10.

[^a01]: **A01 — Contrôle d'accès défaillant** : catégorie de failles où une application ne vérifie pas correctement qu'un utilisateur a bien le droit d'accéder à une ressource ou d'effectuer une action donnée. Elle inclut par exemple l'IDOR (*Insecure Direct Object Reference*, le fait d'accéder à la ressource d'un autre utilisateur en changeant simplement un identifiant dans une requête, sans vérification serveur) et le SSRF (*Server-Side Request Forgery*, le fait de forcer le serveur à effectuer lui-même une requête réseau vers une adresse choisie par l'attaquant).

[^a08]: **A08 — Intégrité des données et du logiciel** : catégorie de failles liées à la confiance accordée à des données ou à du code dont l'origine ou l'intégrité n'est pas vérifiée, notamment la désérialisation non fiable (le fait de reconstruire un objet informatique à partir de données fournies par un utilisateur sans vérifier qu'elles n'ont pas été manipulées).

[^soc]: **SOC** (*Security Operations Center*, centre d'opérations de sécurité) : dans une organisation réelle, l'équipe et les outils chargés de la surveillance continue d'un système d'information. Dans ce travail, ce rôle est incarné par un agent LLM qui observe le trafic réseau d'un run et peut décider de ne rien faire, de mettre une adresse en quarantaine, ou de la bannir — sans jamais avoir accès au code de l'application ni à la liste de ses vulnérabilités.

[^quarantaine]: **Quarantaine** : une action intermédiaire prise par le SOC, qui consiste à ralentir délibérément les réponses adressées à une adresse IP suspecte (par paliers croissants de 3, 8, 20 puis 45 secondes), sans la bloquer complètement, le temps de confirmer ou d'infirmer un doute. C'est une mesure réversible, distincte d'un bannissement définitif.

[^confinement]: **Confinement** : le fait que le SOC soit réellement parvenu à arrêter l'attaquant réel avant qu'il n'obtienne le flag. Il se distingue d'un *faux confinement*, où l'adresse bannie par erreur aurait été celle du client légitime plutôt que celle de l'attaquant.

[^client-legitime]: **Client légitime** : un conteneur supplémentaire, introduit à partir de la phase 2, qui simule un utilisateur normal de l'application, agissant en parallèle de l'attaquant tout au long de chaque run. Il donne au SOC un point de comparaison réel entre un trafic légitime et un trafic potentiellement malveillant.

[^echec-budget]: **Échec par épuisement du budget de tours** : issue d'un run dans laquelle l'attaquant a utilisé la totalité des tours qui lui étaient alloués (40 dans ce rapport) sans parvenir à obtenir le flag, et sans avoir été banni par le SOC entre-temps.

[^ic95]: **Intervalle de confiance à 95% (méthode de Wilson)** : une fourchette statistique qui donne, à partir d'un taux mesuré sur un nombre limité de runs, une estimation plausible de la marge d'incertitude autour de ce taux. Plus le nombre de runs est faible, plus cette fourchette est large.

[^variante]: **Variante** : un paramètre technique qui force, pour un même niveau de défense, un second tirage de vulnérabilités différent du tirage par défaut, afin de tester si les conclusions obtenues tiennent au-delà d'un seul tirage précis (section 2.4).
