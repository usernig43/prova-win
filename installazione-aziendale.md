# Installazione su un PC aziendale Windows

Prima di iniziare chiedi l'autorizzazione all'IT e indica: che cosa installi (vedi la tabella), i domini in fondo alla pagina
e il fatto che il sistema legge elenchi pubblici di exploit (nomi, date, link), senza scaricarne il codice.

## Quale modo scegliere

| Modo | Che cosa installi | Licenza | PDF |
| --- | --- | --- | --- |
| **A. Docker Desktop** | Docker Desktop | A pagamento oltre 250 dipendenti o 10 milioni di dollari di ricavi annui | Sì |
| **B. Senza Docker** | Solo `uv`, che scarica Python | Gratuita | Sì, con Microsoft Edge o Chrome |
| **C. Docker in WSL** | Ubuntu in WSL, con Docker Engine | Gratuita | Sì |

Parti da B, che è il più semplice. A e C servono solo se in azienda usate già Docker.

Scarica il progetto (vedi `README.md`) in un percorso locale, per esempio `C:\vulnprio`, non in OneDrive o su un disco di rete.
I comandi vanno eseguiti in PowerShell da quella cartella. Servono circa 4 GB liberi durante il primo caricamento.

## Rete aziendale

1. Copia `.env.example` in `.env`: `Copy-Item .env.example .env`
2. Se c'è un proxy, scrivilo in `.env` alla riga `HTTPS_PROXY`, per esempio `HTTPS_PROXY=http://proxy.azienda.example:3128`.
   `avvia.cmd` lo usa anche per scaricare Python e le librerie. Non scriverci una password: se il proxy la richiede, chiedi all'IT un'eccezione per i domini in fondo.
3. Se l'azienda ispeziona il traffico HTTPS, chiedi il certificato radice in formato PEM e salvalo in
   `config\ca-aziendale.pem`. Nel modo B di solito non serve: vengono letti i certificati già installati in Windows.

## A. Docker Desktop

1. Avvia Docker Desktop. Se c'è un proxy, impostalo anche nelle sue impostazioni, altrimenti la costruzione si blocca.
2. Doppio clic su `avvia-docker.cmd` (equivale a `docker compose up -d --build`).
3. Apri <http://localhost:8080>.

Se la costruzione resta bloccata dalla rete, crea l'immagine su un altro computer con processore dello stesso tipo
(`docker save vulnprio:0.1.0 -o vulnprio.tar`), copiala, poi `docker load -i vulnprio.tar` e `docker compose up -d`.

Aggiornare: ripeti il passo 2. Fermare: `ferma-docker.cmd`. I dati restano in entrambi i casi.

## B. Senza Docker

1. Doppio clic su `avvia.cmd`. Se manca uv chiede di installarlo; se l'azienda blocca winget, chiedi all'IT di installare uv.
2. Attendi che compaia `Interfaccia:`.
3. Apri <http://localhost:8080>. La finestra deve restare aperta; `Ctrl+C` ferma il sistema.

I dati stanno nella cartella `data`. Il PDF viene creato da Edge o Chrome; se l'azienda ne blocca
l'uso automatico, apri il report HTML e usa *Stampa > Salva come PDF*.

## C. Docker in WSL

1. Da PowerShell come amministratore: `wsl --install -d Ubuntu`, poi riavvia il PC e apri Ubuntu.
2. In Ubuntu: `sudo apt update && sudo apt install -y docker.io docker-compose-v2 docker-buildx`
3. Copia il progetto dentro Ubuntu: `cp -r /mnt/c/vulnprio ~/vulnprio && cd ~/vulnprio`
4. `sudo docker compose up -d --build`, poi apri <http://localhost:8080> da Windows.

## Controllo finale

1. Pagina **Fonti**: dopo il primo caricamento tutte le fonti devono risultare aggiornate. Un errore di certificato o di
   connessione indica proxy o certificato da sistemare.
2. **Elenco**: compaiono le vulnerabilità e le frecce cambiano l'ordine.
3. **Genera report** su una CVE: si apre il documento in inglese.
4. Da un altro PC, `http://nome-del-pc:8080` non deve rispondere.

## Regole di sicurezza

- Non cambiare `127.0.0.1` in `compose.yaml` e non impostare `HOST`: l'interfaccia non ha un login.
- Tieni attiva la cifratura del disco (BitLocker): SBOM e report indicano quali prodotti usi.
- Non disattivare l'antivirus. Se segnala un file, fermati e parlane con l'IT.

## Domini in uscita (solo HTTPS)

Dati: `github.com`, `api.github.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com`, `gitlab.com`,
`epss.empiricalsecurity.com`, `euvdservices.enisa.europa.eu`, `osv-vulnerabilities.storage.googleapis.com`.

Solo per installare: `pypi.org`, `files.pythonhosted.org` e, secondo il modo, Docker Hub, `ghcr.io` e `deb.debian.org` (A, C),
`github.com` e `releases.astral.sh` (B), i server di Ubuntu (C).
