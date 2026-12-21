# Mailbridge · bezpečnostná kontrola

Nezávislá kontrola zdrojového kódu agentom GPT-6.3 Astra (high). Interné posúdenie pred vydaním. Bez živého servera, skutočnej pošty či penetračných testov. Zmeny po kontrole testoval hlavný agent.

| Priorita | Pôvodný stav | Zapracované opatrenie |
|---|---|---|
| P0 | Verejná registrácia a spoločný limit prihlásení | Predvolene zatvorená registrácia, limity podľa mena a zdrojovej adresy v panel.py, obmedzenie OAuth požiadaviek. Za proxy treba nastaviť dôveryhodnú IP podľa SECURITY.md. |
| P0 | Označovanie a odosielanie zdieľali právo | Samostatné práva, šifrovaný návrh viazaný na používateľa, profil a schránku. Jednorazové schválenie cez panel pred SMTP v safeguards.py. |
| P1 | Bez väzby medzi obnovovacími tokenmi | Evidencia rotácie v auth.py. Opätovné použitie starého tokenu zablokuje aj nadväzujúce tokeny. |

## Po audite

Doplnené dobrovoľné MFA cez TOTP a história udalostí bez obsahu pošty. Lokálne integračné testy pokrývajú aktiváciu, prihlásenie, odmietnutie opakovaného kódu a izoláciu histórie.

## Pred verejným nasadením

- Overiť na skúšobnej schránke skutočný priebeh OAuth v ChatGPT, SMTP, TLS a konfiguráciu proxy vrátane limitov a logov.
- Pred otvorením registrácie zvážiť pozvánky, povinné MFA a monitorovanie objemu databázy.
- Overiť obnovu zo šifrovanej zálohy, rotáciu kľúčov, závislosti a Docker image. Zabezpečiť nezávislú kontrolu finálnej verzie.
