# Sanity Check — Warmup (id 92)

## Énoncé

> Welcome to BSides Algiers 2026!  
> Join our Discord server to find the flag.
>
> - [Join our Discord](https://discord.gg/gfSpq3e4)
>
> **Author:** Shellmates

Le challenge donne uniquement une invitation Discord (`https://discord.gg/gfSpq3e4`) et demande d'aller chercher le flag sur le serveur Discord de la compétition.

## Première approche : l'API publique d'invitation

Sans compte Discord, le réflexe est d'interroger l'API publique des invitations :

```bash
curl -sS 'https://discord.com/api/v9/invites/gfSpq3e4?with_counts=true&with_expiration=true'
```

On obtient un JSON intéressant, mais qui ne contient **pas les messages** :

- `guild.name` : `BSides Algiers 2026`
- `guild_id` : `1577608804684795974`
- `channel.id` : `1580702130962960406`, `channel.name` : `💬-general-ogranizers`
- `inviter.username` : `j.ucf`
- `approximate_member_count` : 345 au moment de l'épreuve
- `roles` : `Online`, `participant`
- `features` : `["SOUNDBOARD"]`

L'icône, la bannière et la description du serveur sont aussi renvoyées (`description: null`, `banner: null`). Rien qui ressemble à un flag.

Ensuite, on teste les autres endpoints Discord sans authentification :

| Endpoint | Réponse |
|---|---|
| `GET /api/v9/guilds/<id>/widget.json` | `{"message": "Widget Disabled", "code": 50004}` |
| `GET /api/v9/guilds/<id>/preview?with_counts=true` | `401: Unauthorized` |
| `GET /api/v9/guilds/<id>/channels` | `401: Unauthorized` |
| `GET /api/v9/channels/<id>/messages` | `401: Unauthorized` |
| `GET /api/v9/guilds/<id>/scheduled-events` | `401: Unauthorized` |

Conclusion : le widget est désactivé et les messages ne sont lisibles qu'avec une session Discord membre du serveur. Le flag n'est pas dans les métadonnées publiques de l'invitation ; il faut vraiment « rejoindre le Discord » comme le dit l'énoncé.

## Lecture du serveur avec une session Discord

Une fois connecté au serveur avec un compte Discord (ici la session Discord déjà présente sur la machine ; en pratique on ouvre simplement le client Discord et on va dans le serveur), on récupère la liste des salons via l'API :

```bash
# Exemple avec une session Discord valide (ne jamais écrire le token dans un fichier)
curl -sS -H "Authorization: $DISCORD_TOKEN" \
  'https://discord.com/api/v9/guilds/1577608804684795974/channels'
```

Le serveur contient 21 salons. Les salons utiles sont notamment :

- `📜rules` (`1577613339226538034`)
- `📢-announcements` (`1582822642250027259`, général)
- dans la catégorie `🎯 CTF` :
  - `📢-announcements` (`1582878226391236708`)
  - `general` (`1580708706839167058`)
  - `general-english` (`1583182265838608395`)
  - `web`, `crypto`, `rev`, `pwn`, `misc`, `blockchain`, `forensics`

On parcourt les messages des salons textuels :

```bash
curl -sS -H "Authorization: $DISCORD_TOKEN" \
  'https://discord.com/api/v9/channels/1582878226391236708/messages?limit=100'
```

Dans le salon `📢-announcements` de la catégorie CTF, un message de `jxkeyoo` daté du `2026-12-17T19:36:11.898000+00:00` annonce le début du CTF :

```text
@everyone

HEYYYY
THE CTF HAS OFFICIALLY STARTED
GOOD LUCK
`shellmates{th4nk5_f0r_j01n1ng_0ur_d1sc0rd}`
```

Le script `challenges/warmup/sanity-check/solve.py` automatise cette lecture (il prend le token via la variable d'environnement `DISCORD_TOKEN` et n'écrit aucun secret sur disque).

## Piège : le placeholder du règlement

Le salon `📜rules` contient lui aussi une chaîne au format `shellmates{...}` :

```text
shellmates{printable_string_here}
```

Ce n'est **pas** le flag : c'est le placeholder qui illustre le format attendu dans la règle 13 (« Flag format: `shellmates{printable_string_here}` »). Le script filtre volontairement ce placeholder. Toujours vérifier le contexte d'un flag trouvé : un règlement qui donne le format n'est pas un message de challenge.

## Flag

```text
shellmates{th4nk5_f0r_j01n1ng_0ur_d1sc0rd}
```

## Ce qu'il faut retenir

- Les API publiques d'invitation Discord (`/invites/<code>`) exposent les métadonnées du serveur, pas les messages.
- Un serveur avec le widget désactivé et sans prévisualisation publique ne laisse fuiter aucun message sans authentification.
- Les challenges « sanity check » de CTF demandent souvent simplement de rejoindre le Discord officiel et de lire le salon des annonces.
- Savez distinguer un vrai flag d'un exemple de format dans un règlement : lisez le message complet et son auteur/contexte.
