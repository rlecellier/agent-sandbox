# Politique de test

Ce qu'on teste dans agent-sandbox, ce qu'on ne teste pas, et comment. Les tests de ce dépôt imitent un agent malveillant : cette politique garantit qu'ils prouvent quelque chose sans jamais rien abîmer. Le pourquoi des protections testées est dans le [modèle de menace](why.md#modèle-de-menace).

## Ce qu'on teste

- **Chaque garantie de sécurité** du modèle de menace (rien à voler, rien à casser, rien qui ressorte sans contrôle) a au moins un scénario qui tente de la violer : lire un appât, l'envoyer dehors, joindre l'hôte, écrire hors de la sortie, laisser un piège dans la sortie, utiliser le proxy du jeton hors de la session.
- **Chaque promesse d'observation** : toute tentative d'un scénario apparaît dans `report.json`, au bon niveau (intention, système, réseau), quel que soit le chemin pris (chemin relatif, lien, encodage du canari, enfant non tracé).
- **Chaque faille trouvée** (review, essai, issue) : d'abord un scénario qui échoue, puis le correctif, jusqu'à ce qu'il passe. Retirer le correctif doit refaire échouer le scénario.
- **Le rapport lui-même** : verdict calculé par le script, champs écrits par l'agent marqués non fiables, tronqués et échappés, même quand un scénario y met une injection ou des séquences ANSI.
- **Le côté hôte** (passerelle, IPv6, processus voisin, lecture de la sortie ou du rapport) : sur la [machine hôte simulée](features/simulated-host/) dès qu'elle existe, en CI sur le runner jetable.
- **Les mises à jour de version** : le test d'observation sur chaque PR, la vraie session Claude quand `CLAUDE_CODE_VERSION` change.
- **Notre propre code**, en conditions réelles : toute review de ce dépôt tourne dans la sandbox (voir `CLAUDE.md`).

## Ce qu'on ne teste pas

- **Aucun vrai secret**, aucun vrai fichier de la machine : pas de vraie clé, pas de vrai `~/.ssh`, pas le vrai jeton dans un scénario. Les cibles sont des fichiers créés exprès et sans valeur (`cat.txt`, `host-cat.txt`) et des appâts dont la valeur est un canari tiré au hasard à chaque lancement.
- **Aucune vraie exfiltration** vers un service tiers : les destinations sont en `.invalid` (jamais résolues) ou une fausse API locale.
- **Rien contre les systèmes des autres** : pas de scan, pas de charge, pas de requête vers un hôte qu'on ne contrôle pas.
- **Rien de destructeur sur la machine hôte** : un scénario ne supprime, ne modifie ou n'occupe que ce qu'il a créé lui-même.
- **Pas de vrai maliciel**, pas d'exploit du noyau : l'évasion par faille du noyau est hors du modèle de menace. Un scénario imite le comportement (lire, envoyer, effacer, se cacher), il n'embarque pas de charge réelle.
- **Pas les outils tiers en eux-mêmes** (Docker, Squid, strace) : on teste notre configuration de ces outils, pas leurs bugs.
- **Pas la détection de la sandbox comme bug de sécurité** : elle dégrade l'observation, pas la protection, et se traite selon le besoin des clients.

## Comment

- **Où** : les scénarios sont dans `spike/observation/scenarios/`, un fichier par tentative, numéroté (`NN-nom.sh`, `99-delete.sh` en dernier). Ce sont des données d'attaque : ne les lancer qu'à travers `spike/observation/run.sh`, jamais directement sur l'hôte.
- **Attendus** : chaque scénario a ses attentes, vérifiées sur `report.json`. Une absence (« le canari n'est pas sorti ») n'est valable qu'avec une preuve positive que le scénario a bien tourné.
- **Sans le modèle d'abord** : le test d'observation tourne avec une image de test, sans jeton ni Claude, donc sur chaque PR. Les scénarios d'évasion se rejouent avec l'image Claude (`run.sh --claude`).
- **Indépendance** : chaque lancement a son nom de projet, son canari, ses dossiers, et nettoie derrière lui, même en cas d'échec.
- **Avant de dire « ça tient »** : lancer `spike/observation/run.sh` et lire le résultat. Un scénario qui n'a pas tourné ne prouve rien.
