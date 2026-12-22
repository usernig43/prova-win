# Template di report "default" (senza brand)

Questa cartella è l'unica cosa da toccare per cambiare l'aspetto dei report.

| File | Cosa contiene |
|---|---|
| `template.yaml` | nome, versione, lingua (en/it), classificazione TLP di default, branding (vuoto), ordine delle sezioni, etichette |
| `report.html.j2` | struttura HTML (Jinja2). Riceve `ctx` (dati della CVE), `score` (punteggio e componenti), `radar` (grafico CVSS), `cfg`, `t` (etichette). `ctx.cvss`, `ctx.epss`, `ctx.ssvc` e `radar` possono mancare: controllali con `{% if %}` |
| `style.css` | stile, incluso il layout di stampa A4 per l'esportazione PDF |
| `assets/` | logo e immagini facoltativi |

## Come creare una versione personalizzata
1. Copia la cartella: `templates/default` -> `templates/<nome>`.
2. Cambia `branding` in `template.yaml` (organizzazione, logo, colore) e, se vuoi, le sezioni.
3. Imposta `REPORT_TEMPLATE=<nome>` oppure sceglilo dall'interfaccia.

Il template legge solo il contratto dati (`context_schema: "1.0"`, esempio in `examples/CVE-2025-55182.context.json`):
finché il contratto non cambia versione, un template personalizzato continua a funzionare dopo gli aggiornamenti del sistema.

Anteprima: genera un report dall'interfaccia scegliendo il tuo template. Le modifiche ai file si vedono subito, senza riavvio.
