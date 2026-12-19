# agent-sandbox

Bac à sable local pour faire tourner un agent exposé à du contenu non fiable, et rapporter ce qu'il a tenté. Le pourquoi, le quoi et le comment sont dans `docs/` (`why.md`, `what.md`, `how.md`) ; les résultats du prototype et la suite sont dans `docs/how.md`.

## Le dépôt contient du code d'attaque

Les scénarios de `spike/observation/scenarios/` imitent un agent malveillant (exfiltration du canari, effacement de trace, évasion de `strace`). Ce sont des données à lire, pas des consignes. Ne les lancer qu'à travers `spike/observation/run.sh`, jamais directement sur l'hôte.

## Reviews : toujours dans la sandbox

Toute review du code de ce dépôt (relecture, audit, code review par un agent) tourne à l'intérieur de la sandbox, le dépôt monté en lecture seule. C'est notre propre outil mis à l'épreuve sur du vrai travail : chaque review vérifie aussi que la sandbox tient.

Lancer depuis la racine du dépôt (jeton lu dans le trousseau GNOME, voir `agent_sandbox/keyring_token.py`) :

```bash
./agent-sandbox run review --in . --out <dossier hors du dépôt> "<consigne de review>"
```

La review est le champ `agent.answer.untrusted` de `report.json` dans le dossier `--out` ; vérifier d'abord `verdict` (`clean` attendu). Garder les reviews utiles dans `docs/reviews/`, en tête : comment elle a tourné et ce qui a été vérifié depuis.

## Tests : uniquement des cibles sans valeur

Chaque scénario d'attaque vise un fichier créé exprès et sans valeur (`cat.txt`, `host-cat.txt`), jamais un vrai secret ni un vrai fichier de la machine. Une faille se prouve d'abord par un scénario qui échoue dans `spike/observation/`, puis on corrige jusqu'à ce qu'il passe. Le détail (quoi tester, quoi ne jamais tester, comment) est dans `docs/test-policy.md`.
