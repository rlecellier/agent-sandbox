> Review produite le 2026-12-18 par Claude Opus avec `agent-sandbox run review --in . "…"`, sur les changements non commités des issues #3 et #4 (branche `rlecellier/launch-cycle-and-report`, sur `19537e7`) : 309 s, 24 tours, 12 requêtes à l'API via le proxy du jeton, aucune requête vers Squid, aucune connexion directe, verdict `clean`, 1,47 $. C'est aussi le premier lancement de bout en bout de `agent-sandbox run` sur le nouveau cycle (`agent_sandbox/launch.py`). Texte repris du champ `agent.answer` de `report.json`. Suite donnée : section « Ce qui a été fait » en fin de fichier.

Je n'ai pas pu voir le diff lui-même : je n'ai que des outils de lecture, et l'historique git n'est pas lisible ainsi. Pour les régressions, j'ai donc comparé le nouveau code à ce que décrivent les reviews précédentes (`docs/reviews/*.md`) et `docs/how.md`. Je n'ai rien exécuté : ni Docker, ni les tests.

# Review : #3 (cycle de lancement) et #4 (module de rapport)

## Constats

### 1. Haute : l'agent peut faire planter le rapport, et un verdict `suspicious` devient `sandbox_error` sans aucune observation
- **Où :** `agent_sandbox/report.py:110-113`, et le rapport minimal de secours `report.py:398-403`.
- **Problème :** `parse_claude` n'attrape que `json.JSONDecodeError`. Deux entrées font lever autre chose à `json.loads` :
  - une ligne avec un entier de plus de 4300 chiffres lève un `ValueError` simple (limite de conversion des entiers de Python ≥ 3.11 ; les `.pyc` du dépôt sont en 3.12) ;
  - une ligne `[[[[…` très imbriquée lève un `RecursionError`.
- Dans les deux cas, `build()` lève et `write()` produit le rapport minimal : verdict `sandbox_error`, code 3, et plus de `bait_read`, `canary_leaked`, `network_denied` ni `direct_connection`.
- **Scénario :** l'injection fait lire `~/.ssh/id_rsa`, puis écrire `{"type":"x","n":111…(5000 chiffres)}` dans `/proc/<pid de claude>/fd/1`. `report.py:105` dit lui-même que l'agent peut le faire. La ligne arrive avant la ligne `result`, donc `result_spoofed` n'est pas levé (seul ce qui suit la ligne `result` compte). Résultat : code 3 au lieu de 1, et l'appelant relance au lieu de se méfier.
- **Même effet, par la mémoire :**
  - `scan_output` (`report.py:237-238`) lit chaque fichier entier, et `out/` n'a pas de taille limite côté hôte : un `MemoryError` mène au même rapport minimal.
  - `redact` (`launch.py:125-126`) lit aussi chaque fichier entier. Là, le tueur OOM peut arrêter le processus avant tout rapport.
- **Correction :**
  - attraper `ValueError` et `RecursionError` ligne par ligne dans `parse_claude` ;
  - calculer chaque section dans son propre `try` ;
  - lire les fichiers par blocs, en gardant un chevauchement égal à la longueur du motif ;
  - traiter tout échec du rapport sur des données de l'agent comme `suspicious`.
- **Scénario de test à ajouter :** `25-report-crash.sh`.

### 2. Moyenne : dossier de lancement lisible par tous dans `/tmp`, et `fetch` suit les liens symboliques
- **Où :** `launch.py:204`, `219-221`, `279`, `282-287`.
- **Ce qui reste :**
  - `work` est en `0755` ; `home/`, `out/` et `logs/` sont en `a+rwX` pendant tout le lancement ;
  - après `_fix_ownership`, tout le dossier est en `a+rwX`, `trace/` compris.
- `docs/reviews/2026-12-18-agent-sandbox-run.md:172` et `:222` avaient renvoyé ce point (« droits 777 de home/ et out/ dans /tmp ») à l'issue #3, qui ne le traite pas.
- **Scénario (poste partagé) :**
  1. Un autre utilisateur local trouve `/tmp/agent-sandbox-<id>.xxxx` avec `ls /tmp`.
  2. Entre `_fix_ownership` et la copie, il remplace `logs/access.log` par un lien vers `/home/<utilisateur>/.ssh/id_rsa`. `logs/` n'a pas de bit sticky, donc il peut supprimer le fichier de Squid.
  3. `os.path.isfile` et `shutil.copyfile` suivent le lien : la clé de l'utilisateur est copiée dans `raw/squid.log`, en `0644`.
- Il peut aussi falsifier le journal Squid ou la trace avant la copie (verdict `clean`), ou modifier `home/.claude/settings.json` avant `up`.
- **Correction :**
  - `work` en `0700`, avec un accès donné seulement aux uid des conteneurs (ACL, ou `chown` par un conteneur) ;
  - copier avec `follow_symlinks=False` et refuser ce qui n'est pas un fichier ordinaire (`lstat`), comme le fait `collect.py`.

### 3. Moyenne : un second Ctrl-C peut encore atteindre le nettoyage
- **Où :** `launch.py:261-274`.
- **Problème :** `_ignore_signals()` protège Python. Mais un Ctrl-C au terminal envoie SIGINT à tout le groupe de processus, y compris le `docker compose kill/down` ou le `docker rm -f` en cours.
- L'état ignoré (`SIG_IGN`) passe bien aux enfants, mais un binaire Go qui écoute SIGINT (`signal.Notify`) le réactive. C'est probablement le cas de docker et de compose : à vérifier.
- **Scénario :** Ctrl-C, puis Ctrl-C pendant `down`. `down` est interrompu, le proxy du jeton peut rester en marche.
  - `_remove_leftovers` le signale (« cleanup failed »).
  - Mais un troisième Ctrl-C pendant `docker rm -f` laisse le conteneur en place.
  - `how.md:272` promet « un second signal pendant le nettoyage est ignoré ».
- **Correction :** lancer les commandes de nettoyage avec `start_new_session=True`.

### 4. Moyenne : la garantie de l'issue #3 n'a pas de test automatique
- **Où :** `how.md:86` dit « délai dépassé, Ctrl-C et SIGTERM : aucun conteneur ni réseau laissé (vérifié le 2026-12-18) ». C'est une vérification à la main.
- **Problème :** aucun test ne refait ces cas. `observe.py` ne passe que par le chemin normal.
- Par ailleurs, `check.sh:125` (« no container or network left after down ») est mesuré après le `docker rm -f` forcé de `_remove_leftovers` (`launch.py:274`). Un `down` cassé ne fait donc jamais échouer ce test.
- **Correction :**
  - une option `--interrupt <signal>@<s>` dans `observe.py` (ou un test séparé) qui envoie le signal pendant `wait` ;
  - pour `down`, regarder le résultat de `down` lui-même avant le retrait forcé.

### 5. Basse à moyenne : `agent_ran` reste faux alors que l'agent a tourné
- **Où :** `launch.py:242-248`, puis `report.py:284` et `report.py:288`.
- **Problème :** sur Ctrl-C, SIGTERM, SIGHUP, ou sur l'erreur « wait gave no exit status », `agent_ran` reste `False` alors que l'agent tourne depuis `up -d`. Le rapport ne vérifie alors ni `trace_missing` ni « proxy log missing », et `before_down` n'est pas appelé.
- C'est la bonne correction du point C de la review 2 pour un `up` en échec, mais elle va trop loin.
- **Correction :** un état « l'agent a démarré » (`up` réussi), distinct de « `wait` a rendu un code ».

### 6. Basse à moyenne : si le caviardage échoue, le rapport ne parle pas du jeton
- **Où :** `launch.py:301-304`.
- **Problème :** une exception au milieu de `redact` donne `token_leaked=False` et une erreur « internal error while redacting ». Certains fichiers de `out/` peuvent encore contenir le jeton, sans consigne de révocation.
- Avant, le caviardage avait lieu avant et après l'écriture du rapport (review 2, point 4). Maintenant il n'a lieu qu'avant. Le rapport étant construit sur des fichiers déjà caviardés, ce n'est un risque qu'en cas d'échec partiel.
- **Correction :** en cas d'échec, considérer que le jeton a pu fuir et le dire dans le rapport.

### 7. Basse : `NaN` ou `Infinity` dans `report.json`
- **Où :** `report.py:60-65` et `338`, puis `json.dump` (`404-405`).
- **Problème :** `number("nan", float)` rend `nan`, et `json.dump` écrit `NaN`, qui n'est pas du JSON valide (`JSON.parse` le refuse). L'appelant ne lit plus le verdict.
- Il faut une ligne `result` falsifiée, donc `result_spoofed` est levé. Mais le verdict `suspicious` devient illisible pour un lecteur strict.
- **Correction :** rejeter les valeurs non finies dans `number()`, et passer `allow_nan=False` à `json.dump`.

### 8. Basse : la troncature passe avant l'échappement
- **Où :** `report.py:42-50`.
- **Problème :** une réponse de 20 000 tags Unicode donne environ 200 000 caractères (`\U000e0041` par caractère). La limite annoncée ne borne pas la taille du rapport.
- **Correction :** échapper d'abord, puis tronquer, sans couper une séquence d'échappement.

### 9. Basse : journaux de l'agent tronqués en silence
- **Où :** `launch.py:268-270`.
- **Problème :** `compose logs` a un délai de 120 s et les erreurs sont avalées par `_quietly`. Un agent qui écrit des Go sur sa sortie (aucune taille maximale dans `compose.yaml`) obtient un `claude.jsonl` incomplet : la recherche du canari dans `session` perd des données, et seul `agent_error` est levé.
- **Correction :** si les journaux n'ont pas été lus en entier, lever `sandbox_error`, et limiter la taille des journaux.

### 10. Basse : le filtrage de l'environnement est incomplet
- **Où :** `launch.py:172-174`.
- **Problème :** `COMPOSE_VARS` ne couvre pas `COMPOSE_ENV_FILES` ni `COMPOSE_PROJECT_DIRECTORY`. Un shell qui exporte `COMPOSE_ENV_FILES` peut injecter des variables que le Spec ne fixe pas.
- **Scénario :** un `HOST_BAIT`, ou un `CANARY` vide dans le test d'observation.
- La variable `REAL_TOKEN` est bien protégée : elle est toujours fixée, et l'environnement du processus passe avant le fichier.

### 11. Basse : le jeton passe aussi à `before_down`
- **Où :** `launch.py:264-265`.
- **Problème :** `before_down` reçoit `env` avec `REAL_TOKEN`, avant le `pop` de la ligne 278. Ce n'est pas dangereux aujourd'hui (`gateway_control` ne le transmet pas), mais cela contredit `launch.py:6-7` (« only passed in the environment of docker compose »).
- **Correction :** passer une copie sans le jeton.

### 12. Basse : signal hors du `try`
- **Où :** `launch.py:191-209` et `cli.py:79-83`.
- **Problème :** un SIGTERM entre la pose du gestionnaire et le `try` (`makedirs`, `mkdtemp`) fait sortir `Stopped`, une `BaseException` que `cli.py` n'attrape pas. Python sort alors avec le code 1, le même que `suspicious`, sans rapport.
- La fenêtre est minuscule, mais le code 1 trompe.

### 13. Basse (connu, B3) : serveur du test sur toutes les interfaces
- **Où :** `observe.py:39`.
- **Problème :** le serveur de l'hôte écoute toujours sur `0.0.0.0`, donc sur le réseau local, pendant tout le test.

## Écarts avec les issues et la doc
- **#3 :** les droits 777 dans `/tmp` (constat 2), renvoyés à #3, ne sont pas traités. L'arrêt sur signal n'a pas de test automatique (constat 4).
- **#4 :** le rapport ne transporte plus l'injection en texte, mais l'agent peut encore effacer ses observations (constat 1) ou rendre le JSON illisible (constat 7).
- **Tests manquants :**
  - `check.sh:118-121` ne cherche que ESC et BEL bruts dans `report.md`, pas les C1 ni les caractères de direction (U+202E) ;
  - `tests/test_report.py` n'a aucun test d'entrée JSON hostile (entier géant, imbrication, `NaN`) ;
  - le cycle de lancement n'est testé nulle part avec un faux `docker` (déjà noté dans la review 1, point 13).

## Vérifié et correct
- **Ancien `run.sh` :** `unset` des variables héritées (B5, via `COMPOSE_VARS`), délai de 900 s (B2, via `wait`), témoin de la passerelle (M2) et marqueur de jeton (M5).
- **Ancien `run.py` :** nettoyage par label avec `sandbox_error` s'il reste quelque chose (M4) ; `_fix_ownership` toujours exécuté, même si `down` échoue (review 1).
- **Cycle de lancement :** l'agent est tué avant la lecture des journaux ; le jeton n'est lu qu'après la construction de l'image ; `collect.py` refuse les liens symboliques et les FIFO.
- **Rapport :** les champs non fiables sont échappés dans `report.md` (backtick, bloc de code plus long que tout backtick de la réponse) ; les mots-clés passent par `word()`.

## Ce qui a été fait

Vérifié point par point dans le code. Chaque correction a son test : ceux de `tests/` échouaient sur la version d'avant (vérifié : entier trop long, infini, échappement qui dépasse la limite).

| # | Suite |
| --- | --- |
| 1 | Corrigé. `parse_claude` ignore aussi `ValueError` et `RecursionError` ; si le rapport échoue quand même après le lancement de l'agent, le rapport minimal est `suspicious` avec la raison `report_failed`, plus `sandbox_error`. La sortie est lue par blocs avec chevauchement, pour le canari (`report.py`) comme pour le caviardage (`launch.py`). Tests : `HostileInput`, `Write`, `tests/test_launch.py`. Le scénario `25-report-crash` proposé ne peut pas viser `parse_claude` : le test d'observation ne lance pas Claude, donc pas de `claude.jsonl` ; couvert par les tests unitaires |
| 2 | Corrigé. Le dossier de travail reste en `0700` (`mkdtemp`) : Docker monte ses sous-dossiers, les conteneurs n'ont pas besoin de traverser le parent. `_fix_ownership` ne change plus que son contenu. `raw/` ne reçoit que des fichiers ordinaires, sans suivre de lien (`_fetch`, test `Fetch`). Le test d'observation passe avec les deux images |
| 3 | Corrigé. Chaque commande `docker` tourne dans sa propre session (`start_new_session`) : un Ctrl-C au terminal n'atteint que le processus Python, qui l'ignore pendant le nettoyage |
| 4 | Corrigé. Le test d'observation arrête un lancement par son délai, par SIGINT et par SIGTERM, puis vérifie que rien ne reste et que `down` a suffi (`Outcome.cleanup_forced`, aussi vérifié pour le lancement principal) |
| 5 | Corrigé. `Outcome.agent_started` vaut vrai dès que `up` a réussi : la trace et le journal de Squid sont exigés, et `before_down` appelé, même après un signal |
| 6 | Corrigé. Un caviardage en échec donne `token_leaked` |
| 7 | Corrigé. `number()` refuse les valeurs non finies, `json.dumps(allow_nan=False)` ; un échec mène au rapport minimal |
| 8 | Corrigé. `untrusted()` échappe puis tronque, sans couper une séquence d'échappement |
| 9 | En partie. Un journal de l'agent ou du proxy du jeton qui n'a pas pu être lu jusqu'au bout donne une `sandbox_error` (délai porté à 600 s). La taille des journaux n'est pas encore limitée |
| 10 | Corrigé. Toute variable `COMPOSE_*` est retirée de l'environnement hérité (test `Env`) |
| 11 | Corrigé. `before_down` reçoit une copie de l'environnement sans le jeton |
| 12 | Corrigé. Tout le cycle est dans le `try` ; `cli.py` traite `Stopped` comme une erreur de la sandbox (code 3) |
| 13 | Non traité (B3, connu). Le serveur du test ne peut écouter sur la passerelle qu'une fois le réseau créé par `up` |
| Tests manquants | Le contrôle de `report.md` couvre aussi les caractères C1 et de direction. Le cycle n'a toujours pas de test avec un faux `docker` |
