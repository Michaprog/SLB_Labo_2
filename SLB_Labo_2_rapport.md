# SLB 2026 — Laboratoire 2 « exploits » — Rapport

**Groupe :** B1  **Classe (A/B) :** B
**Membres :** Anthony Ledda - Amine Khelfi - Mikhail Shashkov
**Date :** ___________


> Légende : `[...]` = à compléter · `![Fig. X](...)` = capture à insérer, valeur clé encadrée en rouge et référencée dans le texte.

---

## Table des matières

- Partie 1 — Linux (entraînement, non évalué)
- Partie 2 — Windows (entraînement, non évalué)
- **Partie 3 — Défenses (évalué)**
  - 3.1 chall3 (64 bits)
  - 3.2 chall4 (32 bits)
  - 3.3 chall5 (32 bits)
- Annexes — sources

---

# Partie 1 — Linux (non rendu)

## 1.1 chall1 (32 bits)

### Question 1.1.1 — Référence à `win`
- Fonction qui référence `win` : `[...]`
- Comment (pointeur de fonction / adresse stockée dans `[...]`) : `[...]`
- Condition d'exécution : `[...]`
- Fonction qui fait réellement l'appel : `[...]` (instruction `[call ...]` à `0x[...]`)

![Fig. 1.1 — Ghidra, références à win](img/1_1_xrefs_win.png)

### Question 1.1.2 — Vulnérabilité
`[...]`

### Manipulation 1.1.1 — Adresses et positions
| Élément | Adresse / offset |
|---|---|
| `win` | `0x[...]` |
| buffer `[nom]` | `ebp-0x[...]` |
| `[variable pointeur]` | `ebp-0x[...]` |
| `[variable condition]` | `ebp-0x[...]` |

### Question 1.1.3 — Stack frame
| Adresse | Contenu | Valeur |
|---|---|---|
| `ebp+0x8` | arg1 | `[...]` |
| `ebp+0x4` | saved EIP | `[...]` |
| `ebp` | saved EBP | `[...]` |
| `ebp-0x[...]` | `[...]` | `[...]` |
| `ebp-0x[...]` | `[...]` | `[...]` |

### Manipulation 1.1.2 — Exploitation
![Fig. 1.2 — Arrivée dans win](img/1_1_win.png)

### Question 1.1.4 — Payload
| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | `"A" * [N]` | `[N]` | `[...]` |
| 2 | `p32(0x[...])` | 4 | `[...]` |

---

## 1.2 chall2.32 et chall2.64

### Question 1.2.1 — Référence à `win`, rôle, conditions
`[...]`

### Question 1.2.2 — Vulnérabilité permettant d'appeler `win`
`[...]`

### Manipulation 1.2.1 — Adresses et positions
| Élément | chall2.32 | chall2.64 |
|---|---|---|
| `win` | `0x[...]` | `0x[...]` |
| buffer `[nom]` | `ebp-0x[...]` | `rbp-0x[...]` |
| `[...]` | `[...]` | `[...]` |
| offset buffer → saved EIP/RIP | `[...]` | `[...]` |

### Question 1.2.3 — Stack frame (avant `leave`, données `inChall2_001.dat`)
**chall2.32**

| Adresse | Contenu | Valeur typée | Mot hex |
|---|---|---|---|
| `0x[...]` | `[...]` | `[...]` | `[...]` |

**chall2.64**

| Adresse | Contenu | Valeur typée | Mot hex |
|---|---|---|---|
| `0x[...]` | `[...]` | `[...]` | `[...]` |

![Fig. 1.3 — x/32wx $esp avant leave](img/1_2_frame32.png)
![Fig. 1.4 — x/32gx $rsp avant leave](img/1_2_frame64.png)

### Manipulation 1.2.2 — ret2win
![Fig. 1.5 — win chall2.32](img/1_2_win32.png)
![Fig. 1.6 — win chall2.64](img/1_2_win64.png)

### Question 1.2.4 — Payloads ret2win
| Binaire | # | Octets | Taille | Rôle |
|---|---|---|---|---|
| chall2.32 | 1 | `[...]` | `[...]` | `[...]` |
| chall2.64 | 1 | `[...]` | `[...]` | `[...]` |

### Question 1.2.5 — Flags
- chall2.32 : `[...]`
- chall2.64 : `[...]`

### Question 1.2.6 — Vulnérabilité pour le shellcode, choix du shellcode
- Vulnérabilité : `[...]`
- chall2.32 → `[bash_shellcode.c | lsla_shellcode.c]`, car `[...]`
- chall2.64 → `[...]`, car `[...]`

### Manipulation 1.2.3 — Shellcode via GDB
![Fig. 1.7](img/1_2_sc_gdb32.png)
![Fig. 1.8](img/1_2_sc_gdb64.png)

### Question 1.2.7 — Payloads shellcode (GDB)
| Binaire | # | Octets | Taille | Rôle |
|---|---|---|---|---|
| chall2.32 | 1 | NOP sled | `[...]` | `[...]` |
| | 2 | shellcode | `[...]` | `[...]` |
| | 3 | padding | `[...]` | `[...]` |
| | 4 | `p32(0x[...])` | 4 | `[...]` |
| chall2.64 | ... | `[...]` | `[...]` | `[...]` |

### Question 1.2.8 — Vulnérabilité pour exploiter sans GDB
`[...]`

### Manipulation 1.2.4 — Shellcode sans GDB
![Fig. 1.9](img/1_2_sc_nogdb.png)

### Question 1.2.9 — Payload sans GDB
| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | `[...]` | `[...]` | `[...]` |

---

# Partie 2 — Windows (non rendu)

## 2.1 MediaCoder 0.7.5.4795

### Manipulation 2.1.1 / 2.1.2 — Crash et analyse Immunity
![Fig. 2.1 — Registres au crash](img/2_1_crash.png)

### Question 2.1.1 — EIP et ESP
- EIP = `0x[...]`, provient de `[...]`
- ESP = `0x[...]`, pointe sur `[...]`, car `[...]`

### Manipulation 2.1.3 — EIP = BBBB, [ESP] = CCCC
![Fig. 2.2](img/2_1_bbbb_cccc.png)

### Question 2.1.2 — Payload BBBB/CCCC
| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | `"A" * [X]` | `[X]` | `[...]` |
| 2 | `"BBBB"` | 4 | `[...]` |
| 3 | `[...]` | `[...]` | `[...]` |
| 4 | `"CCCC"` | 4 | `[...]` |

### Manipulation 2.1.4 — calc.exe
![Fig. 2.3](img/2_1_calc.png)

### Question 2.1.3 — Mécanisme abusé
`[...]`

### Question 2.1.4 — Payload calc.exe
| Élément | Rôle | Valeur | Obtenue comment | Utilisée comment par le programme |
|---|---|---|---|---|
| Padding | `[...]` | `[...]` | `[...]` | `[...]` |
| Adresse de retour | `[...]` | `0x[...]` | `[...]` | `[...]` |
| NOP | `[...]` | `[...]` | `[...]` | `[...]` |
| Shellcode | `[...]` | winexecCalcShellcode.c | `[...]` | `[...]` |

---

# Partie 3 — Défenses (évaluée)

## 3.1 chall3 (64 bits, ASLR actif)

### Manipulation 3.1.1 — Analyse Ghidra
![Fig. 3.1 — Liste des fonctions chall3 vs chall2](img/3_1_functions.png)

### Question 3.1.1 — Nouvelles fonctions
| Fonction | Adresse | Apport fonctionnel |
|---|---|---|
| `[...]` | `0x[...]` | `[...]` |
| `[...]` | `0x[...]` | `[...]` |

### Question 3.1.2 — Protections
| Protection | État | Preuve |
|---|---|---|
| Canary | `[actif/inactif]` | `[...]` |
| NX | `[...]` | `[...]` |
| PIE | `[...]` | `[...]` |
| RELRO | `[...]` | `[...]` |
| ASLR (système) | `[...]` | `randomize_va_space = [...]` |
| FORTIFY | `[...]` | `[...]` |

Effet sur le code de la fonction vulnérable (chall2 vs chall3) :
- Prologue : `[...]`
- Épilogue : `[...]`
- Réordonnancement des variables locales : `[...]`

![Fig. 3.2 — Disassembly comparé](img/3_1_canary_asm.png)

### Question 3.1.3 — Stratégie contre ASLR + protections, outil
- Fuite du canary : `[...]`
- Fuite d'une adresse de pile : `[...]`
- Calcul de l'adresse du buffer : `buf = [fuite] - 0x[delta]`
- Outil : `[pwntools]`, parce que `[...]`

### Manipulation 3.1.2 — Shell avec bash_shellcode64.c
![Fig. 3.3 — Shell obtenu, ASLR actif](img/3_1_shell.png)

### Question 3.1.4 — Payloads
**Payload 1 — fuite**

| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | `"A" * [N]` | `[N]` | `[...]` |

Objectif : `[...]`

**Payload 2 — exploitation**

| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | NOP sled | `[...]` | `[...]` |
| 2 | shellcode64 | `[...]` | `[...]` |
| 3 | padding | `[...]` | `[...]` |
| 4 | canary (fuité) | 8 | `[...]` |
| 5 | saved RBP | 8 | `[...]` |
| 6 | `p64(buf + [...])` | 8 | `[...]` |

Objectif : `[...]`

**Payload 3 — déclenchement (si applicable)**

`[...]`

### Question 3.1.5 — Script
Fichier : `exploit_chall3.py` (annexe A)

| Lignes | Rôle |
|---|---|
| `[l.X]` | `[...]` |
| `[l.X–Y]` | `[...]` |

---

## 3.2 chall4 (32 bits, brute force ASLR)

### Manipulation 3.2.1 — Exploit sans ASLR
![Fig. 3.4 — Shell, ASLR désactivé](img/3_2_noaslr.png)

### Question 3.2.1 — Différence chall4 / buffer2
`[...]`

### Question 3.2.2 — Modification du payload buffer2
`[...]`

### Manipulation 3.2.2 — Adresse médiane
![Fig. 3.5 — Sortie du script / histogramme](img/3_2_median.png)

### Question 3.2.3 — Valeur médiane
| N échantillons | Min | Max | Étendue | Médiane |
|---|---|---|---|---|
| `[...]` | `0x[...]` | `0x[...]` | `[...] MiB` | `0x[...]` |

Justification : `[...]`

### Question 3.2.4 — Script
Fichier : `median_chall4.py` (annexe B)

| Lignes | Rôle |
|---|---|
| `[...]` | `[...]` |

### Manipulation 3.2.3 — Brute force (payload dans argv)
![Fig. 3.6](img/3_2_brute_argv.png)

### Question 3.2.5 — Résultat
- Succès : `[oui/non]`
- Nombre d'essais : `[...]`
- Durée : `[...]`

### Question 3.2.6 — Optimisation du payload
- Optimisation : `[...]`
- Réduction estimée de l'espace : `[...]` (calcul : `[...]`)

### Manipulation 3.2.4 — Payload dans une variable d'environnement
![Fig. 3.7 — Localisation de la variable (x/100s *((char **)environ))](img/3_2_environ.png)
![Fig. 3.8 — Shell obtenu](img/3_2_brute_env.png)

### Question 3.2.7 — Résultat
- Succès : `[...]`
- Nombre d'essais : `[...]`
- Durée : `[...]`

### Question 3.2.8 — Optimisation et réduction
| Méthode | Taille du sled | Essais attendus | Essais mesurés | Durée |
|---|---|---|---|---|
| argv | `[...]` | `[...]` | `[...]` | `[...]` |
| env | `[...]` | `[...]` | `[...]` | `[...]` |

Ordre de grandeur de réduction : `[...]`

### Question 3.2.9 — Conclusion sur l'ASLR 32 bits
`[...]`

---

## 3.3 chall5 (32 bits)

Fichier `flag` créé : `[contenu]`

### Manipulation 3.3.1 — checksec
![Fig. 3.9 — checksec chall5](img/3_3_checksec.png)

### Question 3.3.1 — Protections actives
`[...]`

### Question 3.3.2 — Stack frame de `secure_login`
| Adresse | Contenu | Taille | Remarque |
|---|---|---|---|
| `ebp+0x8` | `[arg1]` | 4 | `[...]` |
| `ebp+0x4` | saved EIP | 4 | `[...]` |
| `ebp` | saved EBP | 4 | `[...]` |
| `ebp-0x[...]` | `[saved EBX ?]` | 4 | `[...]` |
| `ebp-0x[...]` | canary | 4 | `[...]` |
| `ebp-0x[...]` | `[buffer ...]` | `[...]` | `[...]` |
| `ebp-0x[...]` | `[...]` | `[...]` | `[...]` |

### Question 3.3.3 — Cible, effet, vulnérabilité
- On écrase : `[...]`
- Effet : `[...]`
- Vulnérabilité : `[...]`

### Manipulation 3.3.2 — Stack smashing naïf
![Fig. 3.10 — *** stack smashing detected ***](img/3_3_smash.png)

### Question 3.3.4 — Payload
| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | `[...]` | `[...]` | `[...]` |
| 2 | `p32(win)` | 4 | `[...]` |

Objectif : `[...]`

### Question 3.3.5 — Autre valeur nécessaire, vulnérabilité(s) de fuite
- Valeur : `[...]`
- Vulnérabilité(s) : `[...]`

### Manipulation 3.3.3 — Fuite puis réutilisation sur une 2e exécution
![Fig. 3.11 — Exécution 1 : fuite](img/3_3_leak_run1.png)
![Fig. 3.12 — Exécution 2 : tentative](img/3_3_run2.png)

### Question 3.3.6 — Payloads
**Payload fuite (exécution 1)**

| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | `[...]` | `[...]` | `[...]` |

**Payload exploitation (exécution 2)**

| # | Octets | Taille | Rôle |
|---|---|---|---|
| 1 | `[...]` | `[...]` | `[...]` |

### Question 3.3.7 — `win` exécutée ? Pourquoi ?
`[...]`

### Manipulation 3.3.4 — Exploitation dans un seul processus
![Fig. 3.13 — Arrivée dans win](img/3_3_win.png)

### Question 3.3.8 — Modifications des payloads
| Modification | Objectif | Effet sur l'exploit |
|---|---|---|
| `[...]` | `[...]` | `[...]` |

### Question 3.3.9 — Script(s)
Fichier(s) : `exploit_chall5.py` (annexe C)

| Lignes | Rôle |
|---|---|
| `[...]` | `[...]` |

### Question 3.3.10 — Flag affiché ? Sinon pourquoi ?
`[...]`

### Manipulation 3.3.5 — Affichage du flag
![Fig. 3.14 — Flag affiché](img/3_3_flag.png)

### Question 3.3.11 — Modifications finales
| Payload | Modification | Objectif | Effet |
|---|---|---|---|
| `[...]` | `[...]` | `[...]` | `[...]` |

---

# Annexes — sources

## Annexe A — `exploit_chall3.py`
```python
# [coller le script, lignes numérotées dans le rendu final]
```

## Annexe B — `median_chall4.py`, `brute_argv.py`, `brute_env.py`
```python
# [...]
```

## Annexe C — `exploit_chall5_leak.py`, `exploit_chall5.py`
```python
# [...]
```