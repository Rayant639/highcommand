# HIGHCOMMAND

> (c) 2026 Rayant639 - tutti i diritti riservati.
> Software proprietario, licenza legata all'HWID in whitelist, nessuna scadenza.
> Vietata la copia, la rivendita o la ridistribuzione senza autorizzazione scritta. Vedi `LICENSE`.

Autoplay per Roblox "Ugc" (place 14422394494) con pannello Rayfield.
Alliance, economia, ricerca, esercito, aviazione, marina, generali e strategia adattiva.

## Avvio

Incolla nella console dell'executor:

```lua
loadstring(game:HttpGet("https://raw.githubusercontent.com/Rayant639/highcommand/main/loader.lua"))()
```

Si apre il pannello HIGHCOMMAND (tasto **K** per mostrarlo/nasconderlo):
- **Autoplay** - accende/spegne il bot
- **Riavvia bot** - riscarica l'ultima versione dal repo e riparte
- **Copia report negli appunti** - stato + ultime righe di log

## File

- `loader.lua` - pannello + controllo HWID + verifica integrita; scarica `autoplay.lua` dal repo a ogni avvio
- `autoplay.lua` - il cervello del bot in formato protetto (VM bytecode proprietaria, vedi sotto)
- `license.json` - lista revoche / kill switch letta dal loader
- `LICENSE` - licenza proprietaria, tutti i diritti riservati

## Licenza / HWID

- La whitelist e dentro `loader.lua` (tabella `WHITELIST`): un HWID autorizzato = licenza permanente, senza scadenza.
- Per aggiungere qualcuno: `gethwid()` dall'executor, riga nuova in `WHITELIST`, push di `loader.lua`.
- Onesta: il codice gira sul client. La whitelist e la licenza fermano l'uso casuale, non un reverse determinato.

## Protezione del codice (stack proprietario)

1. **Obfuscator proprietario (VM bytecode custom)** - `autoplay.lua` non e Lua leggibile: viene compilato in una bytecode personalizzata a stack (30k+ istruzioni, 211 prototipi), con stringhe, numeri, nomi di variabili e costanti rimossi; il flusso e cifrato con xorshift a flusso + base64 e decodificato a runtime da una piccola VM scritta in Lua. Nessun Luraph/IronBrew/PSU esterno.
2. **Verifica integrita SHA-256 nel loader** - `loader.lua` calcola lo SHA-256 del cervello scaricato e lo confronta con l'hash atteso incastonato nel loader (`BRAIN_SHA256`). Payload manomesso o troncato = il bot non parte.
3. **Watermark per licenza** - `autoplay.lua` contiene un watermark derivato dall'HWID autorizzato (`wm: <sha256(HIGHCOMMAND-WM|HWID) primo 16 hex>`); il loader lo verifica prima di eseguire. Ogni build e tracciabile a un HWID.
4. **Revoca a distanza / kill switch** - `license.json`: il loader lo scarica a ogni avvio; se l'HWID compare in `revoked` o `kill` e `true`, il bot non parte.
5. **Branch protetto** - `main` protetto (niente force-push, niente cancellazione); unico collaboratore l'owner; storia ripulita dal sorgente in chiaro.

Limite onesto: chi ottiene il file puo sempre fare dump a runtime o reversare la VM; l'obfuscamento alza il costo, il resto e legale (LICENSE, DMCA) e whitelist.

## Copyright e protezione del codice

- **Licenza proprietaria** in `LICENSE`: nessuna licenza open source (niente MIT/GPL/Apache). Vietati copia, fork pubblico, modifica, rivendita, ridistribuzione, rimozione degli avvisi di copyright e aggiramento della whitelist.
- **Avviso di copyright** in testa a ogni file sorgente (`loader.lua`, `autoplay.lua`) e nel pannello (sezione Info).
- **Data automatica**: il diritto d'autore nasce alla creazione dell'opera (Convenzione di Berna, L. 633/1941, 17 U.S.C.); non serve registrazione.
- **Perche il repo e pubblico**: il loader scarica `loader.lua` / `autoplay.lua` via `raw.githubusercontent.com` senza autenticazione, quindi il repo deve restare pubblico per funzionare nell'executor. Pubblico non significa libero: la licenza vieta comunque copia e ridistribuzione.
- **Copie abusive**: fork pubblici con il codice, mirror su altri repo, forum, pastebin o vendite vanno segnalati a GitHub con una richiesta di takedown DMCA (17 U.S.C. § 512; Direttiva UE 2001/29/CE; L. 633/1941). GitHub rimuove il contenuto e puo sospendere l'account.
