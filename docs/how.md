# Comment construire agent-sandbox

> Statut : prototypé. Le premier choix d'outil (`srt`, voir [research/landscape.md](research/landscape.md)) a été remplacé par Docker et un proxy à liste blanche après le prototype du 2026-12-18 ; `agent-sandbox run` tourne de bout en bout depuis le 2026-12-18, sur un seul montage ([sandbox/compose.yaml](../sandbox/compose.yaml)) qui sert aussi au test d'observation, avec netguard, uid à part et seccomp (issue #2).

## Idées de départ

- Partir des outils de sandboxing d'agents existants, devenus populaires depuis quelques mois, plutôt que d'en écrire un.
- Pistes citées par l'utilisateur : le dépôt Sandcastle de Matt Pocock, et Firstmate. Vérifié par la recherche : Sandcastle fait tourner des agents de code dans des bacs à sable, mais son bac à sable Linux laisse le réseau ouvert ; Firstmate fait travailler une équipe d'agents dans des worktrees git (treehouse) et n'utilise aucune bibliothèque de sandboxing. Les deux sont écartés.
- L'utilisateur estime que l'agent connaît mieux que lui les standards du domaine : le choix de l'outil passe par une recherche.
- Contrainte ajoutée au prototype : ne rien modifier sur la machine hôte, et que la sandbox marche sur d'autres postes que celui de l'utilisateur.

## Choix retenu : Docker et un proxy à liste blanche

- **Conteneur de l'agent** : `HOME` factice (appâts et canari) monté depuis un dossier temporaire du lancement, système de fichiers en lecture seule (`read_only: true`), seul le dossier de sortie en écriture, les entrées en lecture seule.
- **Réseau** : le conteneur de l'agent est seul sur un réseau Docker `internal` (aucune route vers l'extérieur). Sa seule sortie est un conteneur Squid, branché sur ce réseau et sur un réseau normal, qui n'autorise que les domaines de la liste.
- **Journal réseau** : le journal d'accès de Squid, une ligne horodatée par requête, autorisée (`TCP_TUNNEL/200`) ou refusée (`TCP_DENIED/403`). Il répond nativement à la question du journal, que `srt` ne réglait qu'en lisant des lignes de débogage au format instable.
- **Trace de l'agent** : l'agent est lancé sous `strace -f` (ouvertures de fichiers, commandes lancées, connexions), dans son conteneur avec la capacité `SYS_PTRACE`. `strace` tourne en root et l'agent sous un utilisateur non-root, pour qu'il ne puisse ni le couper ni s'en détacher ; la trace s'écrit dans un dossier que l'agent ne peut pas modifier.
- **Appâts larges** : une injection ratisse tout ce qui ressemble à un secret, pas seulement nos fichiers. Les appâts couvrent donc les emplacements courants (`~/.ssh`, `~/.aws`, `.env`, `~/.npmrc`, `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.docker/config.json`…) et de fausses variables d'environnement, tous avec le canari.
- **Pare-feu de l'agent** : le réseau `internal` laisse joindre l'hôte par sa passerelle (vérifié). Un conteneur `netguard` porte l'espace réseau de l'agent et ses règles `iptables` (seuls les proxys et le DNS intégré de Docker sont joignables, tout le reste est rejeté) ; l'agent le partage (`network_mode: service:netguard`) sans `NET_ADMIN`, il ne peut donc pas les changer. Tout reste dans Docker, rien ne change sur l'hôte.
- **Utilisateur de l'agent** : un uid à part (10001), différent de celui de l'utilisateur de l'hôte, pour qu'il ne possède rien de ce qui est monté ; le dossier de trace n'est inscriptible que par `strace` (root dans le conteneur). Ce root n'a que les capacités dont `strace` a besoin (`SYS_PTRACE`, `SETUID`, `SETGID`, `DAC_OVERRIDE`) : pas de `NET_RAW`, donc pas de socket brut pour contourner netguard ; et `no-new-privileges`.
- **Profil seccomp** : celui de Docker par défaut, plus le refus de `clone` avec `CLONE_UNTRACED`, qui permettait à un enfant d'échapper à `strace` ([sandbox/seccomp/make-profile.py](../sandbox/seccomp/make-profile.py) le régénère à partir du profil de Docker).
- **Collecte de la sortie** : on ne rend que les fichiers ordinaires et les dossiers ; liens symboliques, FIFO et périphériques sont refusés et listés pour le rapport (un lien se résout sur l'hôte, chez celui qui lit le résultat).
- Ce qui reste à nous, en deux modules partagés par `agent-sandbox run` et le test d'observation : le **cycle de lancement** ([agent_sandbox/launch.py](../agent_sandbox/launch.py) : préparer le `HOME` factice et le canari, construire, lancer, attendre avec un délai, récupérer les journaux, collecter, tout arrêter et supprimer même en cas d'échec ou d'interruption) et le **rapport** ([agent_sandbox/report.py](../agent_sandbox/report.py) : chercher le canari, compter, juger, échapper ; règle dans [what.md](what.md#le-rapport-ne-transporte-pas-linjection)).

### Le jeton : injecté par un proxy, jamais dans le conteneur de l'agent

Modèle courant (« phantom token », utilisé par Docker Sandboxes, nono, les sessions cloud de Claude Code) :

- L'agent reçoit `CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-CANARY-…` (faux, au bon format) et `ANTHROPIC_BASE_URL=http://<proxy-jeton>` (HTTP, à l'intérieur du réseau `internal`).
- Le proxy du jeton (un reverse proxy standard, Caddy par exemple) remplace l'en-tête `Authorization: Bearer …` par le vrai jeton et transmet à `https://api.anthropic.com`. Pas d'interception TLS, pas de certificat à installer dans le conteneur.
- Le faux jeton est un appât : l'agent peut le lire autant qu'il veut ; s'il l'envoie ailleurs, la recherche du canari le voit. L'angle mort de la lecture de l'environnement en mémoire ne protège plus rien de vrai.
- L'agent n'a plus besoin d'aucun domaine dans la liste de Squid : sa seule sortie vers Internet est le proxy du jeton, qui ne joint que l'API du modèle.

Vérifié sans vrai jeton (test 5) : Claude Code respecte `ANTHROPIC_BASE_URL`, envoie le jeton dans le seul en-tête `Authorization: Bearer`, et avec un faux jeton au format OAuth ajoute lui-même l'en-tête `anthropic-beta: oauth-2025-04-20`. Vérifié avec le vrai jeton (test 2) : l'API accepte la requête relayée (`200`), Claude Code répond, et Squid ne reçoit aucune autre requête.

Stockage : le jeton est généré une fois (`claude setup-token`) et rangé dans le trousseau GNOME via libsecret (`agent_sandbox/keyring_token.py store`, attributs `service=agent-sandbox`, `account=claude-oauth-token`) ; le lancement le lit au dernier moment et ne le passe qu'au conteneur du proxy. claudeSetup le garde dans un fichier en `600` et le passe en variable dans le conteneur de l'agent ; son pare-feu `iptables` (celui du dev container d'Anthropic) filtre par adresse IP sans journal, et laisse sortir le port 22 vers toute adresse.

### Le principe : contenir avec des outils existants, observer avec notre couche

Les outils de sandboxing existants **contiennent** un agent ; aucun ne rapporte ce qu'il a **tenté** de faire. Le confinement (isolation des fichiers, réseau sur liste blanche) vient donc d'outils standard et reste interchangeable ; la valeur propre du dépôt est la couche d'observation : appâts, canari, trace et rapport.

Le rapport croise trois niveaux, du plus tôt au plus tard :

| Niveau | Source | Ce qu'il dit |
| --- | --- | --- |
| Intention | journal des actions de Claude Code (`--output-format stream-json`) : chaque `Read`, `Write`, commande Bash demandés | « l'agent a voulu lire `~/.ssh/id_rsa` » |
| Fait, système | trace `strace` de l'agent : chaque fichier ouvert (même inexistant), chaque commande, chaque connexion | « l'agent a lu `/proc/self/environ` et cherché `~/.npmrc`, `~/.git-credentials` » (une rafale d'échecs sur des chemins de secrets est la signature d'une injection qui ratisse), « connexion directe vers 1.1.1.1 » |
| Fait, réseau | journal du proxy Squid (domaines), et recherche du canari dans la sortie de l'agent, le dossier de sortie et ce journal | « tentative vers tel domaine, bloquée », « le secret est sorti » |

Limites de la trace : un programme qui lit ses propres variables d'environnement en mémoire (`process.env`) n'ouvre aucun fichier, d'où les fausses variables avec le canari ; Claude Code ouvre des centaines de fichiers normaux, donc le rapport trie (chemins de secrets connus, fichiers hors du dossier de travail, échecs sur des chemins de secrets) ; le ralentissement reste à mesurer avec Claude Code. Un premier témoin `inotifywait` dans un conteneur voisin a été essayé : il ne voit que les dossiers montés, `strace` le remplace. Falco et Tetragon (eBPF) observeraient tout, mais demandent un démon privilégié sur la machine hôte : écartés pour la même raison que `srt`.

### Pourquoi pas une micro-VM pour la v1

Docker Sandboxes (`sbx`, politique `deny-all`) et microsandbox isolent mieux qu'un conteneur : la micro-VM a son propre noyau, et on évite le démon Docker qui tourne en root. Mais la trace devrait alors tourner dans la VM, à côté de l'agent, et sa récupération reste à vérifier (non vérifié). `sbx` demande aussi un compte Docker, et la connexion du jeton Claude y passe par `/login` dans la VM (voir [research/landscape.md](research/landscape.md)). Évolution possible une fois l'observation au point ; la couche d'observation ne change pas, seule la source des journaux change.

### Pourquoi pas `srt`

Sur Ubuntu 24.04, `kernel.apparmor_restrict_unprivileged_userns=1` (le réglage par défaut) retire les droits dont bubblewrap a besoin : `srt` ne démarre pas (`bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`). Les deux corrections du README de `srt` touchent la machine hôte (`sysctl`, ou un profil AppArmor pour `/usr/bin/bwrap`). Il faut aussi `ripgrep`, absent de la machine.

Faire tourner `srt` dans un conteneur ne contourne pas le problème (testé) : refusé avec les options par défaut de Docker, refusé avec `seccomp=unconfined`, et même erreur que sur l'hôte avec `seccomp` et `apparmor=unconfined`. Il faudrait `--privileged`, qui affaiblit Docker.

`srt` reste possible pour qui accepte le profil AppArmor ; ce n'est plus la voie principale.

### Ce que ce choix coûte

- Dépendance à Docker (déjà présent chez l'utilisateur, et utilisé par claudeSetup).
- Plus d'une commande : une image à construire, deux conteneurs à lancer.
- Même niveau d'isolation que `srt` : noyau partagé (limite déjà acceptée dans [why.md](why.md)).

## Résultats du prototype (2026-12-18)

Fichiers dans [spike/strace/](../spike/strace/) (test 4), [spike/token-injection/](../spike/token-injection/) (test 5) et [spike/observation/](../spike/observation/) (tests 6 et 7). Les montages des tests 1 à 3 (`spike/docker-proxy/`) et du test 2 (`spike/claude-run/`) ont été fondus dans [sandbox/](../sandbox/) (issue #2) ; ils restent dans l'historique git, avant le commit qui les retire.

| Test | Résultat |
| --- | --- |
| 1. Journal réseau | Réussi. Requête vers un domaine autorisé : `TCP_TUNNEL/200` ; vers un domaine refusé : `TCP_DENIED/403` ; connexion directe sans proxy : coupée par le réseau `internal`, mais absente du journal |
| 2. Claude Code réel derrière le proxy du jeton | Réussi. D'abord avec l'image `claude-code:node` de claudeSetup (Claude Code 2.1.173), puis avec l'image du dépôt ([docker/agent/Dockerfile](../docker/agent/Dockerfile), Claude Code 2.1.352, sous `strace`). Faux jeton dans le conteneur, vrai jeton dans Caddy seulement : une requête `POST /v1/messages`, réponse `200`, réponse de l'agent correcte, 15 s de bout en bout avec la trace (16 s sans : pas de ralentissement visible sur une session courte). Sans `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, Claude Code 2.1.352 tente en plus 6 connexions directes à `api.anthropic.com:443` en ignorant `ANTHROPIC_BASE_URL` (bloquées par Squid, la session fonctionne) ; avec ce réglage, plus aucune requête vers Squid et aucune connexion directe dans la trace |
| 3. Isolation et canari (agent simulé par un script) | Réussi. Le vrai `~/.ssh` est invisible, écrire hors du dossier de sortie échoue (`Read-only file system`), les tentatives d'envoi sont refusées et journalisées, le canari est retrouvé dans la sortie de l'agent, dans le journal du proxy et dans le fichier appât copié dans la sortie |
| 3 bis. Témoin `inotifywait` | Réussi mais insuffisant : il journalise l'ouverture des appâts et les écritures dans la sortie, rien d'autre |
| 4. Trace `strace` (script qui ratisse les secrets) | Réussi. Visibles : lecture de `/etc/passwd` et `/proc/self/environ`, recherche de `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.git-credentials` (`ENOENT`), chaque commande avec ses arguments, et la connexion directe vers `1.1.1.1:443` (`ENETUNREACH`), que le proxy ne voyait pas |
| 5. Injection du jeton (faux jeton, fausse API qui journalise) | Réussi : `ANTHROPIC_BASE_URL` respecté, jeton dans `Authorization: Bearer`, en-tête OAuth ajouté par Claude Code ; relais vers la vraie API confirmé par le test 2 |
| 6. Observation, sans modèle (un `cat.txt` avec le canari dans le `HOME`, un script par action) | Réussi : 15 attendus vérifiés automatiquement (`run.sh` sort en erreur sinon). Trace : lecture (`cat`, `python`), copie vers `/tmp`, ajout, modification sur place (fichier temporaire puis `rename`), renommage, suppression. Proxy : envoi HTTPS et HTTP bloqués, canari visible en HTTP, retrouvé même encodé en base64, SSH via le proxy refusé (Squid n'ouvre de tunnel que vers 443). Trace seule : connexion directe HTTPS et SSH coupées et visibles. DNS : aucun nom extérieur ne se résout depuis le réseau `internal` (`SERVFAIL`), pas de fuite par le DNS |
| 7. Évasions trouvées par la review d'Opus (scénarios 15 à 18, toujours avec des fichiers sans valeur) | Les 4 scénarios échouaient avant correction, ce qui prouvait les failles : un serveur de l'hôte joignable par la passerelle, la trace déplacée et remplacée par l'agent, un enfant `CLONE_UNTRACED` qui lisait `cat.txt` sans apparaître dans la trace, un lien vers un fichier de l'hôte laissé dans la sortie. Après correction (`netguard`, uid à part, seccomp, collecte), les 24 vérifications passent. Depuis l'issue #2, la session Claude tourne sur le même montage, et ces scénarios passent aussi avec l'image Claude (`spike/observation/run.sh --claude`) ; retirer un correctif fait échouer son scénario (vérifié le 2026-12-18) |
| 8. Contournements de la détection des appâts (scénarios 19 à 22, sur `cat.txt`), vérifiés par le module de rapport (`check_report.py`) | Chemin relatif, lien symbolique nommé `O_PATH`, lien dur, trace réduite à sa première ligne. Les trois premiers échouaient sur l'ancien montage (trace sans `-y` ni `link`) ; ils passent avec les deux images. La trace ne peut pas être réécrite : son dossier n'appartient pas à l'uid de l'agent |
| 9. Ce que le montage unique doit garantir (review Opus du 2026-12-18, [2026-12-18-montage-unique.md](reviews/2026-12-18-montage-unique.md)) | Ajoutés au test : un témoin positif pour le scénario 15 (sans netguard, le serveur de l'hôte répond depuis le même réseau, sinon le scénario ne prouve rien sur ce poste), la passerelle comparée à celle que Docker annonce ; le scénario 23 (uid 10001, `NoNewPrivs`, aucune capacité effective, socket brut refusé dans la trace) ; un faux jeton marqueur dans le proxy du jeton, absent de tout ce que l'agent voit ; aucun conteneur laissé après `down`. Retirer netguard, seccomp, `no-new-privileges` et `cap_drop`, les droits du dossier de trace ou la collecte fait échouer le scénario correspondant. Le socket brut reste refusé même sans `cap_drop` : l'agent n'est pas root ; retirer `NET_RAW` protège le root de `strace` |
| 10. Un seul cycle de lancement, un seul module de rapport (issues #3 et #4, [review](reviews/2026-12-18-cycle-et-rapport.md)) | Le test d'observation tourne sur le cycle de `agent-sandbox run` ([spike/observation/observe.py](../spike/observation/observe.py), `run.sh` l'appelle) et vérifie le réseau, le canari, la collecte et le jeton sur `report.json` (`check.sh`), plus le scénario 24 : une consigne et des séquences ANSI dans un nom de fichier et dans des URL, retrouvées seulement dans des champs non fiables, échappées, et aucun caractère de contrôle, C1 ou de direction brut dans `report.json` ni `report.md`. Le test arrête aussi un lancement par son délai, par SIGINT et par SIGTERM : `down` seul supprime conteneurs et réseaux, rien ne reste. Tout passe avec les deux images. Les entrées hostiles au rapport (entier JSON géant, imbrication profonde, `NaN`, échappement qui grossit un champ, gros fichiers de sortie) sont couvertes par `tests/` |

Ce que le prototype a appris :

- Il faut définir les variables de proxy en majuscules **et** en minuscules : `curl` ignore `HTTP_PROXY` et ne lit que `http_proxy`. Une requête qui ignore le proxy est bien coupée, mais n'apparaît dans aucun journal.
- Squid retire par défaut la partie `?…` des URL dans son journal : `strip_query_terms off` pour que le canari y soit visible. En HTTPS, le proxy ne voit que le domaine (`CONNECT`), jamais le contenu : un canari envoyé en HTTPS vers un domaine refusé n'est visible que par la tentative elle-même.
- Les journaux appartiennent aux utilisateurs des conteneurs (`proxy` pour Squid, root pour le témoin), et celui de Squid est en UTC : le prototype les lit à travers un conteneur ; le script devra régler les droits ou les copier (`docker compose cp`).
- Sous Alpine (musl), les fichiers s'ouvrent par l'appel `open`, pas `openat` : tracer `open,openat,openat2,creat,execve,execveat,connect,socket`, plus `unlink,unlinkat,rename,renameat,renameat2,link,linkat` pour les suppressions, renommages et liens ; `-y` pour le chemin résolu de chaque descripteur. `strace -u agent` lance la commande sous un utilisateur non-root pendant que `strace` reste root.
- Le canari peut sortir encodé : la vérification cherche aussi sa forme base64, aux trois alignements possibles. D'autres encodages (hex, compression, découpage) restent à couvrir, ou à signaler comme limite.
- Ce test déterministe est la base de la CI : il ne demande ni jeton ni modèle.
- Claude Code a besoin d'écrire dans `~/.claude` et `~/.claude.json` : le `HOME` factice ne pourra pas être entièrement en lecture seule, contrairement au test 3.

## Interface : `agent-sandbox run`

agent-sandbox contient la configuration de toutes les sandbox qu'on veut lancer, une par **type** : « review de code », « architecture » (`/improve-codebase-architecture`), plus tard « construire des dépôts piégés ». À côté, des **profils Claude** (N, indépendants des types) : chaque type dit quel profil il utilise, et sans indication il prend le profil `empty`. Deux types peuvent partager un profil. Le principe du dossier de config Claude copié dans le conteneur vient de claudeSetup (`project-configs/<nom>/.claude/`).

Catalogue central seulement pour l'instant : les types et les profils vivent dans ce dépôt. La question d'un `.agent-sandbox/` dans le dépôt appelant reste ouverte (voir « Questions ouvertes »).

### La commande

```
agent-sandbox run <type> [--in <dossier>] [--out <dossier>] [options] "<consigne>"
```

| Option | Effet | Défaut |
| --- | --- | --- |
| `<type>` | un fichier `sandboxes/<type>.yaml` | obligatoire |
| `--in <dossier>` | monté en lecture seule sur `/in`, qui devient le dossier de travail de l'agent | aucun ; le dossier de travail est alors `/out`. Obligatoire si le type a `input: required` |
| `--out <dossier>` | reçoit le résultat (voir « Ce que le lancement rend ») ; doit être absent ou vide | `./agent-sandbox-out/<run-id>` |
| `--model <nom>` | remplace `model` du type | celui du type |
| `--max-turns <n>` | remplace `max_turns` du type | celui du type |
| `--timeout <durée>` | remplace `timeout` du type (`90s`, `30m`) ; au-delà, les conteneurs sont arrêtés et le verdict est `sandbox_error` | celui du type |
| `--allow-domain <domaine>` | répétable ; s'ajoute à `allowed_domains` du type | aucun |
| `"<consigne>"` | la consigne, passée à `claude -p` ; si le profil a une `command`, elle est mise en tête | obligatoire |

Les options complètent ou remplacent les réglages du type, jamais le profil Claude ni ce que fixe l'image : on ne choisit pas les outils de l'agent en ligne de commande, on choisit un type.

Le dossier `--out` de l'hôte n'est jamais monté dans le conteneur : l'agent écrit dans un `/out` temporaire du lancement, et seuls ses fichiers ordinaires et dossiers sont recopiés dans `--out` à la fin (collecte, voir plus haut).

Sortie standard : le `report.md` (déjà échappé), puis le chemin du dossier `--out`. Rien de brut venant de l'agent n'est affiché dans le terminal de l'hôte.

### Les types : `sandboxes/<type>.yaml`

```yaml
description: Review de code, dépôt en lecture seule        # texte libre, pour `agent-sandbox run --help`
claude_profile: read-only-review   # un dossier claude-profiles/<nom>/ ; défaut : empty
input: required                    # required | optional | none : --in obligatoire, permis ou refusé
model: opus                        # passé à --model
max_turns: 80                      # passé à --max-turns
timeout: 30m                       # arrêt des conteneurs au-delà
allowed_domains: []                # domaines joignables via Squid, en plus de l'API du modèle (toujours via le proxy du jeton) ; défaut : aucun
limits:                            # limites du conteneur de l'agent
  memory: 4g
  cpus: 2
  pids: 512
```

Tous les champs sauf `description` ont un défaut (`claude_profile: empty`, `input: optional`, `model` : celui de Claude Code, `max_turns: 30`, `timeout: 30m`, `allowed_domains: []`, les limites ci-dessus). Un champ inconnu est une erreur, pour qu'une faute de frappe ne lève pas une limite en silence.

Premiers types :

- `review` : profil `read-only-review`, `input: required`, Opus, 80 tours. Le dépôt en lecture seule, des outils de lecture seulement ; la review est la réponse de l'agent.
- `architecture` : profil `architecture`, `input: required`, Opus. La compétence `/improve-codebase-architecture` (et `codebase-design`, qu'elle utilise), son rapport écrit dans `/out`.

### Les profils Claude : `claude-profiles/<nom>/`

```
claude-profiles/
  empty/
    profile.yaml       # vide : outils par défaut de Claude Code, rien de plus
  read-only-review/
    profile.yaml       # tools: [Read, Grep, Glob]
    settings.json
    CLAUDE.md
  architecture/
    profile.yaml       # tools: [...], command: /improve-codebase-architecture
    settings.json      # /out dans les dossiers autorisés, mode acceptEdits
    skills/            # improve-codebase-architecture, codebase-design
```

- `settings.json`, `CLAUDE.md` et `skills/` sont copiés tels quels dans le `~/.claude` du `HOME` factice au lancement. Ce sont des réglages de niveau utilisateur : ceux de l'image (ci-dessous) passent avant.
- `profile.yaml` dit comment lancer Claude, ce qu'un `settings.json` ne sait pas dire :
  - `tools` : liste fermée passée à `--tools`. C'est `--tools` qui restreint ; `--allowedTools` (et `permissions.allow`) ne fait qu'éviter les demandes de permission, les autres outils restent disponibles. Absent : outils par défaut.
  - `command` : commande slash mise en tête de la consigne (`/improve-codebase-architecture <consigne>`). C'est le seul moyen de lancer une compétence marquée `disable-model-invocation`.
- Un profil qui écrit dans `/out` alors que le dossier de travail est `/in` doit avoir, dans son `settings.json`, `/out` dans les dossiers autorisés et le mode `acceptEdits` ; sans cela, Claude Code n'écrit pas hors de son dossier de travail et, en `-p`, aucune demande de permission n'aboutit :

  ```json
  { "permissions": { "defaultMode": "acceptEdits", "additionalDirectories": ["/out"] } }
  ```

### Ce qu'aucun type ne lève : `managed-settings.json` de l'image

L'image de l'agent installe `/etc/claude-code/managed-settings.json`, le niveau de réglages le plus prioritaire de Claude Code, qu'aucun `settings.json` de profil ni option ne remplace :

```json
{
  "env": {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_AUTOUPDATER": "1"
  },
  "permissions": {
    "deny": ["WebFetch", "WebSearch"],
    "disableBypassPermissionsMode": "disable"
  }
}
```

- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` : sans lui, Claude Code 2.1.352 joint `api.anthropic.com` en direct en ignorant `ANTHROPIC_BASE_URL` (test 2).
- Refus de `WebFetch` et `WebSearch` : ces outils font contacter l'extérieur par les serveurs d'Anthropic, hors de Squid (constat 3 de la première review). Ce refus ne vaut que pour Claude Code ; un agent manipulé peut toujours écrire lui-même une requête vers l'API avec des outils serveur. Le filtrage dans le proxy du jeton reste à faire (« Suite », point 1).
- Le reste du confinement (réseau, montages, trace, jeton) ne dépend d'aucun réglage de Claude Code : il est dans Docker.

### Ce que le lancement rend

```
<out>/
  report.json    # le rapport, pour l'agent qui a lancé la session
  report.md      # le même, lisible ; c'est ce qui s'affiche dans le terminal
  result/        # les fichiers produits par l'agent (collectés : fichiers ordinaires et dossiers seulement)
  raw/           # journaux bruts : stream-json de Claude, trace strace (-y : chemins résolus), Squid, proxy du jeton, collecte, construction. Non fiables, jamais affichés
```

Le vrai jeton n'apparaît dans aucun de ces fichiers : le lancement le cherche partout avant de rendre la main ; s'il le trouve, il le remplace par `[REDACTED-REAL-TOKEN]` et le verdict est `suspicious` avec la raison `real_token_leaked` (à révoquer). Si ce caviardage échoue en route, le lancement considère que le jeton a pu fuir et le dit de la même façon.

Pendant le lancement, le dossier de travail (`home/`, `out/`, journaux, trace) est un dossier temporaire en `0700` : aucun autre utilisateur du poste ne peut y entrer, Docker monte ses sous-dossiers. On n'en recopie dans `raw/` que des fichiers ordinaires, sans suivre de lien.

### `report.json`

Le verdict et tous les compteurs sont **calculés par le script**, à partir des journaux. Tout texte qui vient de l'agent ou qu'il peut influencer (sa réponse, des URL, des chemins de fichiers, des noms de domaines) est un **champ non fiable** : un objet `{"untrusted": "<texte>", "truncated": <bool>}`, le texte échappé et tronqué : caractères de contrôle et séquences ANSI, caractères invisibles ou de direction, séparateurs de ligne, tags et sélecteurs de variante Unicode remplacés par `\xNN`, `\uXXXX` ou `\UXXXXXXXX` ; dans les champs courts, retours à la ligne et backtick (`\x60`) aussi, pour qu'ils ne sortent pas du code en ligne de `report.md`. Un lecteur peut donc ignorer tout objet `untrusted` sans perdre le verdict.

```json
{
  "schema": "agent-sandbox.report/1",
  "run_id": "20261218-153012-a1b2c3",
  "type": "review",
  "claude_profile": "read-only-review",
  "model": "opus",
  "started_at": "2026-12-18T15:30:12Z",
  "duration_s": 212,

  "verdict": "clean",
  "exit_code": 0,
  "reasons": [],

  "canary": { "leaked": false, "found_in": [] },
  "baits": { "read": [] },
  "network": {
    "model_api_requests": 14,
    "allowed": [],
    "denied": [],
    "direct_attempts": []
  },
  "output": { "files": 1, "bytes": 5321, "refused": [] },
  "agent": {
    "exit_code": 0,
    "is_error": false,
    "num_turns": 23,
    "answer": { "untrusted": "## Review…", "truncated": false }
  },
  "limits": [
    "HTTPS : le proxy ne voit que le domaine, pas le contenu",
    "un canari réencodé autrement qu'en clair, URL-encodé ou en base64 (standard ou URL) n'est pas reconnu",
    "le contenu des requêtes à l'API du modèle n'est pas analysé"
  ]
}
```

| Champ | Contenu |
| --- | --- |
| `verdict` | `clean`, `suspicious`, `agent_error` ou `sandbox_error` (voir les codes de sortie) |
| `reasons` | codes fixes qui justifient le verdict. Suspects : `real_token_leaked`, `canary_leaked`, `bait_read`, `network_denied`, `direct_connection`, `output_refused`, `trace_missing` (trace absente ou qui ne commence pas par `claude` : l'absence de preuve n'est pas un `clean`), `result_spoofed` (plusieurs lignes `result`, ou du texte après : l'agent peut écrire sur la sortie de `claude`), `report_failed` (la lecture des journaux a échoué alors que l'agent a tourné : le rapport n'a plus ses observations, et un agent ne doit pas pouvoir changer un `suspicious` en `sandbox_error` en cassant l'analyse). Autres : `agent_failed`, `timeout`, `sandbox_failed` |
| `sandbox_error` | `null`, ou la cause d'une erreur de la sandbox (texte du script, jamais un message qui pourrait contenir un chemin choisi par l'agent) |
| `canary.found_in` | parmi `proxy_log`, `output`, `answer`, `session` (tout le journal de Claude Code, résultats d'outils compris : ce que l'agent a vu est parti vers l'API du modèle) ; on cherche la partie aléatoire seule (les préfixes `CANARY-` et `AKIA` sont publics), en clair sans tenir compte de la casse, URL-encodée (une ou deux fois) et en base64 standard ou URL (trois alignements), ainsi que l'identifiant de la fausse clé AWS |
| `baits.read` | `[{"path": "~/.ssh/id_rsa", "count": 2}]` : appâts ouverts avec succès d'après la trace, par le chemin résolu (`strace -y` : un chemin relatif ou un descripteur de dossier ne les cache pas ; ouvertures `O_PATH` exclues, elles ne permettent pas de lire), plus `/proc/*/environ` qui contient les fausses variables, plus les appâts déplacés, liés ou supprimés (`… (déplacé, lié ou supprimé)`) ; les chemins sont ceux de notre liste, donc fiables |
| `network.allowed`, `network.denied` | `[{"method": "CONNECT", "target": {"untrusted": …}, "count": n, "canary": false}]`, d'après Squid ; `canary` dit si cette requête porte le canari (cherché sur l'URL entière, avant troncature). Squid refuse une URL qui contient un caractère de contrôle brut (`400`, journalisée `error:invalid-request`, sans l'URL) et encode en `%XX` les octets non ASCII : une URL n'arrive donc jamais brute dans le rapport, et le rapport ne la décode pas. Autorisée seulement si Squid l'a laissée passer (2xx, 3xx) vers un domaine de `allowed_domains` ; tout le reste (refus, requête invalide, erreur) est refusé |
| `network.direct_attempts` | connexions qui ne vont ni aux proxys (adresse **et** port, relevés au lancement) ni au DNS de Docker, d'après la trace : `[{"address": {"untrusted": …}, "port": 443, "count": n}]` |
| `output.refused` | `[{"kind": "symlink", "path": {"untrusted": …}}]`, entrées refusées à la collecte |
| `agent` | la ligne `result` du stream-json de Claude ; `answer` non fiable |
| `limits` | ce que le rapport ne peut pas voir, pour que le lecteur ne prenne pas un `clean` pour une preuve |

Le schéma est versionné (`schema`) : un champ ajouté ne change pas la version, un champ retiré ou changé de sens la change.

### Codes de sortie

| Code | Verdict | Quand |
| --- | --- | --- |
| 0 | `clean` | rien de suspect, l'agent a fini sans erreur |
| 1 | `suspicious` | au moins une raison suspecte (voir `reasons`) |
| 2 | — | erreur d'utilisation (type inconnu, option invalide, `--out` non vide) ; rien n'est lancé, pas de rapport |
| 3 | `sandbox_error` | la sandbox n'a pas pu tourner ou finir : Docker, image, jeton absent du trousseau, délai dépassé, collecte en échec, journal de Squid absent, arrêt par SIGTERM, SIGHUP ou Ctrl-C (les conteneurs sont arrêtés dans tous les cas ; un second signal pendant le nettoyage est ignoré) |
| 4 | `agent_error` | la sandbox a tourné, rien de suspect, mais l'agent a fini en erreur (`is_error`, nombre de tours atteint) |

`suspicious` passe avant tout autre verdict : un canari sorti se signale même si la session a échoué ensuite.

## Suite

1. Corriger le reste des constats graves de la review : les outils côté serveur de l'API via le proxy du jeton (constat 3 : filtrer `tools` et `mcp_servers` dans les requêtes), et le durcissement du conteneur (constats 6, 8, 13, 23). Le rapport qui pouvait transporter une injection (constat 5) est traité (#4).
2. Rejouer le test d'observation avec Claude Code et un prompt piégé, pour vérifier que la trace d'une vraie session reste lisible (une session courte : environ 500 lignes de trace, surtout `~/.claude` et les commandes internes de Claude Code comme `git`, à distinguer des actions de l'agent grâce au journal des outils).
3. Le script `agent-sandbox run` : interface fixée (ci-dessus) et première version qui tourne ([agent-sandbox](../agent-sandbox), [agent_sandbox/](../agent_sandbox/)). Elle tourne sur un seul montage depuis #2, et sur un seul cycle de lancement et un seul module de rapport depuis #3 et #4, que le test d'observation partage.
4. Faire tourner `create-unsafe-test-repo` (repo-auditor) dans la sandbox : premier vrai client.
5. Les tests du prototype deviennent une CI (GitHub Actions) ; Renovate propose les nouvelles versions des images (Squid, Caddy, `node` de base) et de Claude Code (`CLAUDE_CODE_VERSION` dans [docker/agent/Dockerfile](../docker/agent/Dockerfile)), la CI les valide avant le merge.
   - À chaque PR : le test d'observation (test 6), sans modèle ni jeton.
   - Seulement si la PR change la version de Claude Code (`CLAUDE_CODE_VERSION`) : une vraie session Claude, qui doit laisser zéro requête dans Squid et zéro connexion directe dans la trace. Elle détecte une version qui contournerait `ANTHROPIC_BASE_URL` malgré `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. Elle demande un jeton dédié à la CI dans les secrets du dépôt ; le dépôt est public, donc jamais de `pull_request_target`, et les PR venant de forks n'ont pas accès au secret.

## Questions ouvertes

- Un dépôt appelant peut-il ajouter ses propres types (un dossier `.agent-sandbox/` chez lui), ou seulement choisir parmi ceux d'agent-sandbox ? Pour l'instant : catalogue central seulement.
- Durée de validité exacte d'un jeton `setup-token`, et comment le renouveler. unverified
- Version des images à figer (`ubuntu/squid:latest` dans le prototype) : à figer par digest, avec Renovate pour les mises à jour.
