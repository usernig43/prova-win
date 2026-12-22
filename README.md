# Priorità vulnerabilità per Windows

Raccoglie dati pubblici sulle vulnerabilità da fonti autorevoli, li confronta e mostra quali gestire per prime: sfruttamento
confermato, exploit pubblici, probabilità di attacco, gravità. Per ogni CVE il pulsante **Genera report** crea un documento
HTML o PDF in inglese, con un template senza brand che puoi cambiare.

Funziona su Windows 10 e 11 senza Docker, senza diritti di amministratore, senza chiavi né account.

## Avvio

1. Scarica il progetto in una cartella locale (non OneDrive né disco di rete):

   ```
   git clone https://github.com/usernig43/prova-win.git C:\vulnprio
   cd C:\vulnprio
   ```

   Se manca Git: `winget install --id Git.Git -e`, poi riapri il terminale. In alternativa, da GitHub: **Code > Download ZIP**.
2. Avvia con un doppio clic su `avvia.cmd`, oppure dal terminale:

   ```
   .\avvia.cmd
   ```

   La prima volta, se manca [uv](https://docs.astral.sh/uv/), il programma chiede se installarlo: rispondi `S`.
   uv scarica da solo Python e le librerie nelle versioni verificate.
3. Quando compare `Interfaccia:`, apri <http://localhost:8080>.

Il primo caricamento scarica circa 1,1 GB e dura alcuni minuti, secondo la rete; la lista si riempie man mano. Servono circa
4 GB liberi. Poi i dati si aggiornano da soli ogni ora, o subito con **Aggiorna ora**.

| Cosa | Come |
| --- | --- |
| Fermare | `Ctrl+C` nella finestra, oppure chiudila. I dati restano nella cartella `data` |
| Riavviare | di nuovo `avvia.cmd` |
| Aggiornare il programma | ferma, `git pull`, poi `avvia.cmd` |
| Ripartire da zero | ferma e cancella la cartella `data` |
| Porta 8080 occupata | cambia `PORT` nel file `.env`, creato al primo avvio |
| Controllare le fonti | pagina **Fonti** |

Su un PC aziendale chiedi prima l'autorizzazione all'IT. Proxy, certificato aziendale e domini da consentire sono in
[installazione-aziendale.md](installazione-aziendale.md).

### Con Docker Desktop (facoltativo)

Avvia Docker Desktop, poi doppio clic su `avvia-docker.cmd`. Per fermare: `ferma-docker.cmd`. Docker Desktop è a pagamento nelle
aziende con più di 250 dipendenti.

### PDF

Senza Docker il PDF viene creato da Microsoft Edge, già presente in Windows, o da Chrome. Alcune aziende ne bloccano l'uso automatico: in
quel caso apri il report HTML e usa *Stampa > Salva come PDF*.

## Come funziona

- **Elenco**: vulnerabilità in ordine di priorità, P1-P4 (P1 entro 4 giorni, P2 10, P3 30, P4 ciclo ordinario).
- **Genera report**: report in inglese, HTML o PDF, per la CVE aperta.
- **Le mie tecnologie**: le CVE che riguardano i prodotti che usi salgono in lista.
- **SBOM**: carichi l'elenco dei componenti di un'applicazione (CycloneDX o SPDX 2, in JSON) e vedi le vulnerabilità di quelle
  versioni, con la versione a cui aggiornare. Il confronto avviene sul tuo PC. Copre npm, PyPI, Maven, Go, NuGet, RubyGems,
  crates.io e Packagist. Per provare: `examples\sbom-esempio.cdx.json`.

## Personalizzare

| Cosa | Dove |
| --- | --- |
| Aspetto e testi del report | copia `templates\default` in `templates\<nome>`, modificala, scegli il template nella pagina della CVE o con `REPORT_TEMPLATE` in `.env` |
| Pesi, fasce P1-P4 e tempi di intervento | `config\scoring.yaml`, poi riavvia |
| Intervallo di aggiornamento | `SYNC_INTERVAL_MINUTES` in `.env`, poi riavvia |

## Fonti

CISA KEV, EUVD di ENISA (vulnerabilità sfruttate), FIRST EPSS, CVE.org con le valutazioni CISA Vulnrichment, OSV con GitHub
Advisory, Metasploit, Nuclei templates, Exploit-DB e l'elenco PoC-in-GitHub. Degli exploit si leggono solo i metadati: **nessun
codice viene scaricato o eseguito**.

## Sicurezza

L'interfaccia non ha un login, quindi risponde solo da questo computer (`127.0.0.1`). Non impostare `HOST` e non esporla in rete.
Tieni attivi la cifratura del disco (BitLocker) e l'antivirus.

Le librerie sono fissate in `uv.lock`. Resta una vulnerabilità nota senza correzione pubblicata, CVE-2026-137940 in Pillow: riguarda la
funzione ImageMath, che questo progetto non usa.

## API

`/api/vulnerabilities?tier=P1&kev=1&days=30&q=cisco`, `/api/vulnerabilities/CVE-...`, `/export.csv`, `/health`, `/metrics`.

## Sviluppo e prove

`uv run pytest` esegue le prove senza rete. `uv run python tests\prova_completa.py` prova il sistema acceso, con le fonti vere. A ogni modifica
del codice GitHub ripete le prove su macchine Windows (scheda **Actions**).

`vulnprio\sources` legge le fonti, `pipeline.py` raccoglie, `score.py` assegna il punteggio, `context.py` prepara i dati del report,
`report.py` lo disegna, `app.py` è l'interfaccia.
