# Grand Theft Auto VIIX (forensics, id 84)

## Contexte et énoncé

Le challenge fournit deux fichiers :

- `v2x-client.core` : core dump ELF 64 bits d'un processus Linux
  `/opt/mta/bin/v2x-client` ;
- `v2x-client.log` : journal du client V2X.

L'énoncé :

> Our V2X misbehaviour detection system flagged unusual lamp behaviour from one
> of the vehicles on the network. We suspect that vehicle is compromised and is
> leaking data off the fleet.
> We dumped the memory of its V2X client process, together with the process log,
> for investigation.
> Find what is being leaked.
> The dump is from a 64-bit Linux x86-64 process. The executable is not included
> and neither are its symbols. The vehicle was not alone on the network and
> other stations were transmitting.

Le titre « Grand Theft Auto VIIX » et l'indice sur le comportement des
**lampes** (`exteriorLights`) orientent vers les messages CAM (Cooperative
Awareness Message) V2X. Un CAM contient un « low frequency container » avec
l'état des feux extérieurs du véhicule : c'est un canal caché tout trouvé.

## Première analyse des fichiers

### Le journal

`v2x-client.log` contient 1226 lignes :

- démarrage de `v2x-client 4.2.1 (vanetza 12eb84d)` ;
- codec `uper`, modules `EN302637-2v141-CAM`, `TS102894-2v131-CDD` ;
- chargement de `7 tickets` d'autorisation ;
- attachement de `aux-telemetry 0.4.1` (profil 1, canal `aux0`), ouverture de
  `/opt/mta/etc/aux.d/profile.bin` puis suppression de la source ;
- 1212 lignes `received packet from <MAC> (<n> bytes)` provenant de 5 adresses
  MAC voisines (`02:1a:9c:40:11:20` à `24`) ;
- 6 rotations de ticket : `authorisation ticket rotated (pool index 1..6),
  station ID reassigned by pseudonym manager`.

Le log ne contient pas les charges utiles des paquets : il donne surtout le
contexte (module CAM, 7 pseudonymes, profil auxiliaire suspect).

### Le core dump

`readelf -n` montre les modules chargés (dont `EN302637-2v141-CAM` et
`TS102894-2v131-CDD` via vanetza) et les segments mémoire. Le tas du processus
se trouve dans le segment à l'adresse virtuelle `0x55f3b5716000`, taille
`0x52000`. En cherchant des chaînes, on retrouve les lignes du log et des
arguments :

```text
--tx-ring 640
--decoded-retain 6
--rx-cache 96
--aux-profile /opt/mta/etc/aux.d/profile.bin
--station-id 2040966425
```

`2040966425` en hexadécimal vaut `0x79a6ad19` : c'est l'identifiant de station
initial du véhicule. Les options `tx-ring 640` et `rx-cache 96` indiquent que le
tas contient des anneaux de trames CAM conservées en mémoire.

## Décoder les CAM UPER

Les messages CAM sont encodés en **UPER** (Unaligned Packed Encoding Rules,
ASN.1). Le journal donne exactement les modules utilisés :

- `EN302637-2v141-CAM` : spécification CAM ETSI EN 302 637-2 v1.4.1 ;
- `TS102894-2v131-CDD` : dictionnaire commun ETSI TS 102 894-2 v1.3.1.

On récupère ces deux fichiers ASN.1 (par exemple depuis le dépôt Vanetza) et on
compile avec `asn1tools` :

```bash
pip install asn1tools
python3 - <<'PY'
import asn1tools
spec = asn1tools.compile_files(
    ["EN302637-2v141-CAM.asn", "TS102894-2v131-CDD.asn"], "uper"
)
PY
```

L'en-tête ITS PDU d'un CAM est :

```text
protocolVersion = 2   (1 octet)
messageID       = 2   (1 octet, cam)
stationID       = 4 octets big-endian
```

On cherche donc les motifs `02 02` dans les segments du core et on tente de les
décoder comme `CAM`. Le script `solve.py` en décode **809** dans l'ensemble des
segments (dont la grande majorité dans le tas). Un exemple de CAM décodé :

```python
{
 'header': {'protocolVersion': 2, 'messageID': 2, 'stationID': 2040966425},
 'cam': {
   'generationDeltaTime': 44357,
   'camParameters': {
     'basicContainer': {
        'stationType': 5,
        'referencePosition': {
           'latitude': 531083063, 'longitude': 87290836, ...
        }
     },
     'highFrequencyContainer': ('basicVehicleContainerHighFrequency', {...}),
     'lowFrequencyContainer': (
        'basicVehicleContainerLowFrequency',
        {
          'vehicleRole': 'default',
          'exteriorLights': (b'\x83', 8),
          'pathHistory': [...]
        }
     )
   }
 }
}
```

Le champ intéressant est :

```asn1
BasicVehicleContainerLowFrequency ::= SEQUENCE {
    vehicleRole      VehicleRole,
    exteriorLights   ExteriorLights,
    pathHistory      PathHistory
}
ExteriorLights ::= BIT STRING {
    lowBeamHeadlightsOn      (0),
    highBeamHeadlightsOn     (1),
    leftTurnSignalOn         (2),
    rightTurnSignalOn        (3),
    daytimeRunningLightsOn   (4),
    reverseLightOn           (5),
    fogLightOn               (6),
    parkingLightsOn          (7)
} (SIZE(8))
```

## Isoler le véhicule compromis et ses pseudonymes

En regroupant les CAM décodés par `stationID`, on observe deux populations :

- cinq stations avec `exteriorLights` **toujours égal à `0x80`** et peu de
  messages (10 à 26 CAM) : ce sont les autres stations/voisins, sans variation
  de feux ;
- sept identifiants de station avec beaucoup de CAM et des `exteriorLights`
  variant entre `0x80` et `0x8f` : ce sont les **7 pseudonymes** du véhicule
  compromis, un par ticket d'autorisation.

Les sept pseudonymes et leurs plages de `generationDeltaTime` (ms modulo
65536) sont :

| stationID | plage génération | nb CAM uniques |
|---|---:|---:|
| `0x79a6ad19` | 35954 → 44457 | 77 |
| `0x61784f50` | 44557 → 55461 | 110 |
| `0x48010d4d` | 55561 → 65464 puis 28 → 928 | 110 |
| `0x3e3ceb2e` | 1028 → 11932 | 110 |
| `0x3ca0024c` | 12032 → 22935 | 110 |
| `0x3fd1259e` | 23035 → 33939 | 110 |
| `0x505670eb` | 34039 → 35939 | 20 |

L'identifiant initial du log est `0x79a6ad19` ; les rotations de tickets
expliquent le passage aux six autres pseudonymes. En remettant les messages
dans l'ordre chronologique modulo 65536 à partir de `generationDeltaTime =
35954` (début du pseudonyme initial), on obtient une trajectoire continue
(latitude/longitude qui avancent de ~1,5 m par CAM de 100 ms) et **647 CAM
uniques**.

Quelques remarques sur les copies :

- le tas contient plusieurs copies des mêmes CAM (anneaux/caches) ;
- trois copies « corrompues » au voisinage des rotations avaient
  `exteriorLights = 0x00` et une longitude incohérente ; on garde la copie non
  nulle, cohérente avec la trajectoire ;
- il manque quelques CAM au tout début de la fenêtre du pseudonyme initial
  (slotsécrasés/perdus), mais le message est répété et donc entièrement
  récupérable.

## Lire le canal caché dans `exteriorLights`

Les valeurs `exteriorLights` du véhicule compromis sont toutes de la forme
`0x8X` : le bit 0 (feux de croisement) est allumé, et les quatre bits de poids
faible (`X`) varient. En prenant le demi-octet bas de chaque CAM dans l'ordre
chronologique et en l'écrivant en hexadécimal, on obtient une longue chaîne de
caractères hexadécimaux :

```python
hex_stream = "".join(format(lights & 0x0F, "x") for lights in ordered_lights)
```

En regroupant les caractères deux par deux et en décodant chaque paire comme un
octet hexadécimal (`bytes.fromhex`), on lit de l'ASCII ! Par exemple, un extrait
du flux donne :

```text
73 68 65 6c 6c 6d 61 74 65 73 7b 67 72 34 6e 64 5f ...
 s  h  e  l  l  m  a  t  e  s  {  g  r  4  n  d  _  ...
```

Le message complet est :

```text
shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```

Il est répété en boucle toutes les **142 CAM** : 130 CAM pour les 65 caractères
du flag (2 CAM = 1 caractère ASCII car chaque CAM porte un chiffre hexadécimal)
suivi de 12 CAM codant 6 octets binaires `9c be aa 55 01 41`, qui servent de
séparateur/marqueur. Sur les 647 CAM ordonnés, on retrouve **trois copies
complètes** du flag aux indices 118, 260 et 402, identiques, plus des copies
partielles au début/à la fin (à cause de la fenêtre circulaire du ring).

Le script `solve.py` affiche :

```text
[*] 809 CAM décodés dans les segments du core
[*] pseudonymes du véhicule (rotation de tickets) :
    ['0x3ca0024c', '0x3e3ceb2e', '0x3fd1259e', '0x48010d4d',
     '0x505670eb', '0x61784f50', '0x79a6ad19']
[*] 647 CAM uniques ordonnés à partir de generationDeltaTime=35954
[+] copie complète @ index 118: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+} (séparateur suivant: 9cbeaa550141)
[+] copie complète @ index 260: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+} (séparateur suivant: 9cbeaa550141)
[+] copie complète @ index 402: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+} (séparateur suivant: 9cbeaa550141)
FLAG: shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```

Remarque sur le `+` : le flux contient bien `... 52 33 53 50 33 43 54 2b 7d`
(`R3SP3CT+}`) suivi du séparateur `9cbeaa550141`. Le `+` (`0x2b`) est donc à
l'intérieur du flag, avant l'accolade fermante.

## Flag

```text
shellmates{gr4nd_th3ft_4ut0_thr0ugh_th3_3xt3r10r_l1ghts_R3SP3CT+}
```

## Pourquoi ça marche

- Le profil `aux-telemetry` chargé au démarrage (puis supprimé) détourne le
  champ `lowFrequencyContainer.exteriorLights` du CAM. Au lieu de refléter
  seulement l'état des lampes, ses 4 bits bas encodent un chiffre hexadécimal
  par CAM.
- Deux CAM consécutifs (100 ms chacun) portent les deux chiffres hexadécimaux
  d'un caractère ASCII. Le message est émis en boucle, avec un séparateur
  binaire de 6 octets (`9cbeaa550141`) tous les 142 CAM.
- La détection de miscomportement V2X a remarqué les changements anormaux des
  feux ; le dump mémoire du client contient l'anneau des CAM transmis
  (`tx-ring`), donc tout le flux caché, même après disparition du profil.
- Les autres stations ont un `exteriorLights` fixe à `0x80`, ce qui permet de
  distinguer le véhicule compromis et ses 7 pseudonymes.

## Leçons et pièges de débutant

- Penser à **décoder les protocoles** (ASN.1 UPER) plutôt que de chercher des
  chaînes en clair dans le core : le flag n'apparaît jamais tel quel.
- `generationDeltaTime` est un compteur de millisecondes modulo 65536 : il faut
  ordonner cycliquement les messages, pas simplement par valeur croissante.
- Un même véhicule change d'identifiant de station à chaque rotation de ticket :
  ne pas traiter chaque `stationID` comme un véhicule différent.
- Le dump contient des copies multiples et quelques copies corrompues ; il faut
  dédupliquer et vérifier la cohérence (position, vitesse) avant de lire le
  canal.
- Un champ BIT STRING comme `exteriorLights` peut cacher un canal covert : les
  4 bits bas sont ici des chiffres hexadécimaux, et il faut les regrouper deux
  par deux pour obtenir de l'ASCII.
- Script de résolution sauvegardé : `challenges/forensics/grand-theft-auto-viix/solve.py`
  (les fichiers ASN.1 sont dans `challenges/forensics/grand-theft-auto-viix/asn1/`).
