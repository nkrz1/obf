# Comment ça marche

## Idée générale

Une valeur écrite dans le code source reste chiffrée dans le binaire. Elle n'est déchiffrée qu'au moment où le programme l'utilise. Après l'usage, elle est effacée ou remise chiffrée.

Exemple :

- Source : `"aaaa"`
- Dans le binaire : `qsdahohjio` (octets chiffrés)
- Pendant l'appel : `aaaa` (buffer pile)
- Après l'appel : `qsdahohjio` ou zéros

Rien de tout ça n'est visible pour qui lit le binaire sans exécuter le code.

## Menace : déobfuscation statique

Un outil comme [unxorer](https://github.com/SamuelTulach/unxorer) émule les chemins d'exécution avec Unicorn et cherche des chaînes sur la pile. Un simple XOR avec une clé constante est cassé tout de suite : un outil trouve la boucle, la clé, et recalcule le clair sans lancer le programme.

Conséquences pour nous :

- **Pas de XOR seul.** Chaque octet passe par plusieurs opérations non linéaires.
- **Pas de clé constante.** La clé change par build, par usage de macro, et par position.
- **Pas de boucle simple.** La clé n'est jamais stockée en clair dans le binaire : elle est recalculée à partir du salt.
- **Mélange entre octets.** L'octet chiffré dépend de l'octet précédent, donc impossible de déchiffrer un octet isolé.
- **Effacer la pile.** Après l'usage, le clair est écrasé pour qu'un scan de pile ne le trouve pas.

Un émulateur peut toujours exécuter la fonction de déchiffrement, puisque le code est dans le binaire. Le but est de rendre l'analyse chère, pas impossible.

## Étapes

### 1. Compilation (compile-time)

La macro `obf( valeur )` crée un objet `constexpr`. Cet objet contient :

- les octets chiffrés ;
- un salt (nombre unique par usage).

Le chiffrement se fait avec des fonctions `constexpr` : tout le calcul a lieu pendant la compilation. Le compilateur met l'objet final dans la section constante du binaire. Le texte clair n'est jamais écrit dans le binaire.

La clé d'un octet vient de :

- la seed de build (`__DATE__` + `__TIME__`), donc les clés changent à chaque compilation ;
- le salt de l'objet (différent pour chaque appel de macro) ;
- la position de l'octet.

Aucune de ces données n'est une clé fixe. La clé est recalculée au runtime avec `detail::mix`.

### 2. Chiffrement d'un octet

Pour un octet `b` à la position `i`, avec un sel `prev` (l'octet chiffré précédent) :

1. dériver la clé ( deux séries de `( add, rot, xor, mul )` + une clé de S-box ) avec `mix( seed, salt, i, prev )` ;
2. tour 1 : `b = b + add0`, `b = rol( b, rot0 )`, `b = b ^ xor0`, `b = b * mul0` (modulo 256, facteur impair donc inversible) ;
3. S-box sur les nibbles en 4 tours façon Feistel, dépendante de la clé ;
4. tour 2 : `b = b + add1`, `b = rol( b, rot1 )`, `b = b ^ xor1`, `b = b * mul1`.

Le déchiffrement applique chaque étape dans l'ordre inverse. Toutes les opérations sont inversibles modulo 256 :

| Étape | Inverse |
|-------|---------|
| addition de `k0` | soustraction de `k0` |
| rotation gauche | rotation droite |
| XOR `k2` | XOR `k2` |
| multiplication par `k3\|1` | multiplication par `inv( k3\|1 )` |
| S-box Feistel | même réseau, tours dans l'ordre inverse |

Le chaînage `prev` rend le déchiffrement séquentiel : on ne peut pas traiter un octet sans avoir traité le précédent.

### 3. Déchiffrement au runtime

Il y a deux usages.

**Valeur scalaire** (`int`, `float`, `enum`, `char`…) : la fonction `decrypt` reconstitue la valeur dans une variable locale. Elle est utilisée puis oubliée.

**Chaîne** (`char*`, `wchar_t*`…) : un objet `text` est créé sur la pile, avec trois états internes.

| État | Contenu |
|------|---------|
| `locked` | rien en clair, les octets chiffrés restent dans `.rdata` |
| `clear` | le buffer pile contient le texte clair (après `c_str( )` ou `data( )`) |
| `wiped` | le buffer est remis à zéro par `wipe( )` ou le destructeur (écriture `volatile`) |

### 4. Déchiffrement progressif

Pour les chaînes, l'accès peut se faire caractère par caractère :

- lire `s[ i ]` déchiffre seulement le caractère `i` (et ceux avant lui, à cause du chaînage) et renvoie une copie : rien n'est gardé en clair ;
- lire `s.c_str( )` déchiffre tout le buffer d'un coup et passe en état `clear` ;
- `s.wipe( )` efface le buffer et repasse en état `wiped`, et le destructeur efface aussi.

Le texte clair n'existe donc que le temps de l'usage.

## Schéma

```
source            compilation            binaire                  exécution
"aaaa"  ---->  enc_byte ( constexpr )  ---->  octets chiffrés  ---->  clair sur la pile  ---->  effacé
```

## Types supportés

- Chaînes : `char`, `wchar_t`, `char8_t` (`char16_t`, `char32_t` aussi), raw strings.
- Scalaires : `bool`, `char`, `wchar_t`, entiers signés et non signés de 8 à 64 bits, `float`, `double`, `enum`.
- Données binaires : n'importe quel tableau d'éléments trivially copyable (ex : `uint8_t bytes[]`, `int32_t ids[]`).
- Toute constante ou macro passée à `obf( ... )` prend le bon chemin selon son type.

## Modules du header

| Module | Rôle |
|--------|------|
| `detail::mix` | mélange 64 bits entre les valeurs |
| `detail::fnv1a` | hash pour la seed de build |
| `detail::key_at` | clé d'un octet selon seed, salt, position et chaînage |
| `detail::enc_byte` | chiffre un octet |
| `detail::dec_byte` | déchiffre un octet |
| `detail::store` | objet constexpr des octets chiffrés |
| `detail::site_salt` | salt unique par usage de macro |
| `text` | buffer pile déchiffré à la demande puis effacé |
| `decrypt` | point d'entrée runtime pour chaque type |

Chaque module fait une seule chose.

## Limites connues

- Le texte clair existe un court instant sur la pile. Un debugger ou un émulateur peut le voir pendant l'appel.
- Le déchiffreur est dans le binaire. Un émulateur comme Unicorn peut exécuter la fonction de déchiffrement.
- Pas d'anti-debug dans cette version.
- `pointer` : une adresse est connue seulement au runtime, donc pas de chiffrement compile-time. À traiter à part.
- C++20 est nécessaire (fonctions `constexpr` évoluées).
- Le buffer d'une chaîne vit jusqu'à la fin de l'expression complète. Pour le garder, l'assigner à une variable : `auto s = obf( "texte" );`.

## Contrôles anti-émulateur

Avant de déchiffrer, le code vérifie son environnement. Si le contrôle échoue, un masque est appliqué sur chaque octet déchiffré : le texte sort corrompu.

- `cpuid_ok( )` : vérifie les feuilles CPUID de base (SSE, SSE2), la présence des feuilles étendues et une chaîne de marque non vide. Un émulateur simplifié comme Unicorn ne fournit pas toujours ces valeurs.
- `timing_ok( )` : lit `rdtsc` avant et après une petite boucle de mélange. Si le delta est nul (compteur figé ou lecture simulée à 0) ou absurde, le contrôle échoue. Sous x64dbg, le CPU est réel, donc le delta est normal et le debug n'est pas cassé.
- `environment_mask( )` : renvoie 0 si tout va bien, sinon une valeur non nulle (`0xA5` pour CPUID, `0x5A` pour le timing).

Le masque est appliqué dans `decrypt_bytes` et `decrypt_byte_at`, donc partout (chaînes, scalaires, binaires, `operator[]`).

## Obfuscation du déchiffreur

- `dec_byte_obf` : l'inverse du chiffrement est éclaté en machine à états `switch` avec état `volatile`, plusieurs états factices et des transitions qui passent par `opaque_true( )`. Le graphe de contrôle est découpé en nombreux blocs difficiles à suivre.
- `sbox_inverse_obf` : les 4 tours du S-box inverse sont aussi une machine à états `opaque_true` avec états factices.
- `decrypt_bytes` et `decrypt_byte_at` : les boucles de déchiffrement sont éclatées en machine à états (`index` et `prev` en `volatile`, états factices, branche de corruption jamais prise).
- `opaque_true` / `opaque_zero` : fonctions `noinline`. `opaque_cell` renvoie une des deux cellules `volatile` (graine et `opaque_link( graine )`). `opaque_zero` recalcule `opaque_mix( cellule 0 )` et le XOR avec la cellule 1 (toujours 0) ; `opaque_true` compare les deux valeurs par `( ( diff + 1 ) >> 1 ) == 0` (toujours vrai).
- `opaque_mix` : machine à états `switch` `noinline` (états 0 à 5, états factices 6 à 10) avec deux accumulateurs croisés `lo` / `hi` (`volatile`), chaque transition testant `opaque_flag( )`. `opaque_link` est la version constexpr, utilisée seulement pour la table d'initialisation.
- `opaque_flag` : sa propre machine à états `switch` `noinline` sur une autre paire de cellules `volatile` liées par `opaque_flag_link`, renvoie toujours vrai.
- Le compilateur ne peut rien plier (appels non inlinés, lectures volatiles). Le résultat sert au calcul de clé et à l'état du switch (`opaque_zero( ) & 7`).
- `key_at_obf` : ajoute un bruit nul (`opaque_zero`) et une branche factice avant la dérivation de clé.
- Les fonctions de déchiffrement restent `inline` : le code obfusqué se recopie dans chaque appelant au lieu de laisser une fonction propre et lisible.
