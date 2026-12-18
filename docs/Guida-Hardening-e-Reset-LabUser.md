# Guida Tecnica: Hardening e Reset dell'Account Standard (`labUser`) su Windows Pro Education

Guida riepilogativa per mantenere pulite macchine remote **Windows 10/11 Pro Education** in workgroup, garantendo che l'account standard (`labUser`) resti confinato nel proprio profilo e ripristinabile allo stato di primo accesso, mantenendo al contempo `LabAdmin` e `winget` pienamente operativi.

---

## Indice

1. [Obiettivo e contesto](#1-obiettivo-e-contesto)
2. [Reset del profilo utente locale al primo accesso](#2-reset-del-profilo-utente-locale-al-primo-accesso)
3. [Modifiche fuori dal profilo ("fughe" che sopravvivono al reset)](#3-modifiche-fuori-dal-profilo-fughe-che-sopravvivono-al-reset)
4. [Confronto tra edizioni di Windows (focus su Pro Education)](#4-confronto-tra-edizioni-di-windows-focus-su-pro-education)
5. [GPO e MLGPO (`Non-Administrators`)](#5-gpo-e-mlgpo-non-administrators)
6. [Hardening fuori da MLGPO (ACL, Registro, Blocco installazioni e `winget`)](#6-hardening-fuori-da-mlgpo-acl-registro-blocco-installazioni-e-winget)
7. [Shared PC Mode e nota su AD / Entra ID](#7-shared-pc-mode-e-nota-su-ad--entra-id)
8. [Checklist operativa consigliata per Windows Pro Education](#8-checklist-operativa-consigliata-per-windows-pro-education)

---

## 1. Obiettivo e contesto

- **Ambiente:** macchine remote in workgroup con **Windows 10/11 Pro Education**.
- **Account:**
  - `LabAdmin` (Amministratore): deve mantenere pieno controllo sul sistema e poter usare strumenti di gestione e deploy come `winget`.
  - `labUser` (Account standard): non deve poter installare programmi/giochi né alterare il sistema o lasciare residui permanenti fuori dal proprio profilo.
- **Strategia di base:** confinare tutto ciò che l'utente standard può modificare all'interno del suo profilo (oppure bloccarlo a monte tramite policy e ACL), così che un **reset del profilo** riporti la macchina allo stato iniziale pulito.

---

## 2. Reset del profilo utente locale al primo accesso

Per riportare un account locale allo stato di primo accesso **non serve eliminare e ricreare l'account**: è sufficiente **eliminare il suo profilo utente** operando da un altro account amministratore mentre l'utente target è completamente disconnesso.

Al login successivo Windows rigenera da zero `C:\Users\<Utente>`, `NTUSER.DAT` (`HKCU`), `AppData` e la configurazione iniziale copiandoli da `C:\Users\Default`.

### Metodo PowerShell (consigliato / automatizzabile)

```powershell
$sid = (Get-LocalUser -Name 'labUser').SID.Value

Get-CimInstance -ClassName Win32_UserProfile |
    Where-Object { $_.SID -eq $sid } |
    Remove-CimInstance
```

Questo utilizza l'API WMI/CIM nativa per rimuovere in modo coerente sia la cartella del profilo sia la chiave di registro in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>`.

### Metodo da GUI

1. `Win + R` → `sysdm.cpl`
2. **Avanzate** → sezione **Profili utente** → **Impostazioni**
3. Selezionare il profilo desiderato → **Elimina**

### Solo reset del profilo vs. eliminazione e ricreazione account

| Aspetto | Solo eliminazione profilo | Eliminazione + ricreazione account |
| :--- | :--- | :--- |
| **SID utente** | Rimane invariato | Viene generato un nuovo SID |
| **Cartella profilo / `HKCU` / AppData** | Eliminati e rigenerati al login | Eliminati e rigenerati al login |
| **Password e gruppi** | Mantenuti | Vanno reimpostati |
| **Permessi NTFS esterni / Task pianificati legati al SID** | Restano validi per lo stesso SID | I vecchi SID diventano orfani |

### Avvertenze critiche

- **Disconnessione completa:** `labUser` non deve avere sessioni attive o processi residui che bloccano `NTUSER.DAT`. Se la rimozione fallisce per file in uso, riavviare prima la macchina.
- **Mai cancellare a mano solo `C:\Users\<Utente>`:** se rimane la voce in `ProfileList`, al login successivo Windows caricherà un profilo temporaneo (`TEMP`) generando errori.
- **Modifiche a livello macchina (`HKLM`, `ProgramData`, `C:\`):** il reset del profilo non annulla ciò che è stato scritto fuori dal profilo.

---

## 3. Modifiche fuori dal profilo ("fughe" che sopravvivono al reset)

Anche se un account standard non può scrivere in `C:\Program Files`, `C:\Windows` o `HKLM`, ha comunque spazi scrivibili esterni al profilo.

### Cosa succede ai programmi/giochi dopo il reset del profilo

1. **Programmi installati nel profilo (`AppData\Local\Programs`, `Desktop`, `Download`, `HKCU`):** spariscono completamente (eseguibili, dati, salvataggi, voci di registro).
2. **App/giochi del Microsoft Store (`AppX` / `MSIX`):** non compaiono più all'utente al login successivo e i dati in `AppData\Local\Packages` vengono cancellati, ma i pacchetti binari in `C:\Program Files\WindowsApps` possono restare temporaneamente su disco finché Windows non li ripulisce in background.
3. **File/programmi messi fuori dal profilo:** collegamenti e chiavi `HKCU` spariscono, ma i file restano su disco e possono continuare a occupare spazio o essere avviabili direttamente.

### I 5 punti di persistenza fuori da `C:\Users\<Utente>`

1. **Cartelle scrivibili su disco:**
   - **Root di `C:\`:** per impostazione predefinita, il gruppo `Authenticated Users` ha il permesso di creare cartelle direttamente in `C:\` (es. `C:\Giochi`) e controllarle.
   - **`C:\Users\Public`:** cartella condivisa accessibile in scrittura agli utenti standard.
   - **Eventuali altri volumi (`D:\`, `E:\`):** spesso scrivibili di default da `Authenticated Users`.
   - **`C:\ProgramData` e `C:\Windows\Temp`:** gli utenti possono crearvi file/cartelle *(attenzione: restringere a tappeto questi due percorsi può rompere applicazioni legittime)*.
2. **Pacchetti Microsoft Store:** `C:\Program Files\WindowsApps`.
3. **Cestino del volume:** `C:\$Recycle.Bin\<SID>` (resta fuori da `C:\Users\labUser`: con stesso SID i file cestinati riappaiono; con nuovo SID rimane una cartella orfana).
4. **Task pianificati (`Task Scheduler`):** in `C:\Windows\System32\Tasks` un utente standard può creare task personali (spesso generati da updater di app per-utente) che sopravvivono al reset del profilo.
5. **Dispositivi/periferiche a livello macchina:** es. dispositivi Bluetooth accoppiati o dati salvati in cartelle di programmi di terze parti con ACL permissive.

---

## 4. Confronto tra edizioni di Windows (focus su Pro Education)

Nonostante il nome, **Windows 10/11 Pro Education è basata su Windows Pro**, non su Windows Education/Enterprise:
- ❌ **Non include** il **Unified Write Filter (UWF)** (ripristino totale bit-per-bit del disco al riavvio).
- ❌ **Non include** **AppLocker** gestibile nativamente via GPO locale.
- ✅ **Include** **MLGPO**, **WDAC (App Control for Business)**, **Shared PC Mode** e pieno controllo su **ACL NTFS / Registro**.

| Meccanismo contro modifiche e residui | Home | Pro | Pro Education | Enterprise / Education |
| :--- | :---: | :---: | :---: | :---: |
| Hardening ACL su `C:\`, `D:\`, `C:\Users\Public` + pulizia `$Recycle.Bin` e Tasks | Sì | Sì | **Sì** | Sì |
| **MLGPO (`Non-Administrators`)** + `DisableUserInstalls` | No | Sì | **Sì** | Sì |
| **WDAC (App Control for Business)** | No | Sì | **Sì** | Sì |
| **Shared PC Mode** (gestione/reset automatico profili Guest o Dominio) | No | Sì | **Sì** | Sì |
| Blocco Microsoft Store via policy (`RemoveWindowsStore` / Package removal) | No | Limitato/ignorato via GPO | **Parziale** *(meglio WDAC o rimozione AppX)* | Sì |
| **AppLocker** via GPO locale | No | Solo MDM/CSP | **No** *(solo MDM/alternativa WDAC)* | Sì |
| **Unified Write Filter (UWF)** *(overlay volatile, azzera tutto al reboot)* | No | No | **No** | Sì |

---

## 5. GPO e MLGPO (`Non-Administrators`)

### Differenza tra GPO di dominio, LGPO e MLGPO

- **GPO di dominio (Active Directory):** distribuite centralmente dal Domain Controller ai PC del dominio.
- **LGPO standard (`gpedit.msc`):** GPO locale per PC non a dominio. Ha una *Configurazione computer* (`HKLM`) e una *Configurazione utente* (`HKCU`), ma quest'ultima si applica a **tutti gli utenti, inclusi gli amministratori**.
- **MLGPO (Multiple Local Group Policy Objects):** estende la LGPO sui PC in workgroup separando la *Configurazione utente* su **3 livelli** (in ordine di precedenza crescente):
  1. **LGPO base (Computer locale):** Computer + Utente per tutti.
  2. **Gruppi locali:** `Administrators` oppure **`Non-Administrators`** (ideale per bloccare tutti gli account standard come `labUser` lasciando libero `LabAdmin`).
  3. **Singolo utente locale:** policy dedicata a un singolo account specifico.

### Gestione via GUI (`mmc`) e percorsi su disco

1. `Win + R` → `mmc`
2. **File → Aggiungi/Rimuovi snap-in → Editor oggetti Criteri di gruppo → Aggiungi**
3. **Sfoglia → Utenti → `Non amministratori`** → **OK**

Percorsi dei file `.pol` su disco:
- **LGPO base:** `C:\Windows\System32\GroupPolicy\` (`Machine\Registry.pol` e `User\Registry.pol`)
- **MLGPO `Non-Administrators`:** `C:\Windows\System32\GroupPolicyUsers\S-1-5-32-545\User\Registry.pol`
  *(per riferimento: `S-1-5-32-544` = `Administrators`; `<SID utente>` = singolo utente)*

### Distribuzione automatica da remoto con `LGPO.exe`

Con `LGPO.exe` (*Microsoft Security Compliance Toolkit*) è possibile applicare le policy via script senza usare `mmc` su ogni macchina:
- `/m` → Configurazione computer
- `/u` → LGPO Utente base
- `/un` → MLGPO **`Non-Administrators`**
- `/ua` → MLGPO `Administrators`
- `/u:<NomeUtente>` → MLGPO per un singolo utente

### Cosa configurare in MLGPO (`Non-Administrators`)

| Obiettivo | Impostazione in MLGPO (`User Configuration`) | Note / Limiti |
| :--- | :--- | :--- |
| **Blocco cambio sfondo desktop** | `Desktop → Desktop → Desktop Wallpaper` + `Control Panel → Personalization → Prevent changing desktop background` | Copertura 100% su desktop e tasto destro su immagini |
| **Blocco cambio tema** | `Control Panel → Personalization`: `Load a specific theme`, `Prevent changing theme`, `Prevent changing color and appearance`, `Prevent changing sound scheme`, `Prevent changing mouse pointers`, `Prevent changing screen saver` | Aggiungere `Settings Page Visibility` per bloccare anche il selettore Chiaro/Scuro nell'app Impostazioni |
| **Blocco Impostazioni e Schermata di blocco** | `Control Panel → Settings Page Visibility` usando `hide:...` oppure whitelist `showonly:...` (es. `showonly:sound;display;bluetooth`) | Nasconde `lockscreen`, `personalization-background`, `themes`, `colors`, `regionlanguage`, ecc. (utile su Pro Education dove le GPO dedicate Lock Screen sono limitate); in alternativa `Prohibit access to Control Panel and PC settings` |
| **Blocco lingue di Windows** | `Control Panel → Regional and Language Options → Restricts the UI languages Windows should use for the selected user` + nascondere `regionlanguage;regionlanguage-languageoptions;regionlanguage-adddisplaylanguage;typing` in `Settings Page Visibility` | Per blindare anche il layout tastiera contro scorciatoie/API, aggiungere ACL in sola lettura su `HKCU\Keyboard Layout\Preload` |
| **Blocco dimensioni icone Desktop** | `Desktop → Don't save settings at exit` (`NoSaveSettings = 1`) | Non blocca `Ctrl + Rotellina` in tempo reale, ma annulla qualsiasi spostamento/ridimensionamento icone al logoff/riavvio *(opzionale e invasivo: `Remove File Explorer's default context menu`)* |
| **Cestino** | `Desktop → Remove Recycle Bin icon from desktop` | Rimuove l'icona del Cestino. La **sola rinomina** non ha una GPO dedicata (vedi sezione 6) |
| **Protezioni anti-esecuzione / anti-aggiramento** | `System → Removable Storage Access → Removable Disks: Deny execute access`<br>`System → Prevent access to the command prompt`<br>`System → Prevent access to registry editing tools`<br>`System → Don't run specified Windows applications` (`DisallowRun`) | Impedisce l'esecuzione da USB, blocca `cmd` e `regedit`, e tramite `DisallowRun` permette di bloccare `winget.exe`, `AppInstaller.exe` e `powershell.exe` solo per `labUser` *(nota: `DisallowRun` guarda solo il nome file, non sostituisce WDAC)* |

---

## 6. Hardening fuori da MLGPO (ACL, Registro, Blocco installazioni e `winget`)

**Hardening** significa ridurre i permessi e le funzionalità predefinite troppo permissive del sistema. Una **ACL** (*Access Control List*) è la lista dei permessi (NTFS o Registro di sistema) che stabilisce chi può leggere, scrivere o creare oggetti.

### A. Hardening ACL sul filesystem (fuori profilo)

1. **Root di `C:\`:** verificare i permessi attuali con `icacls C:\` (di default `NT AUTHORITY\Authenticated Users` ha il permesso `(AD)` = *Append Data / Create Directories*). Rimuovere i permessi di scrittura/creazione cartelle a `Authenticated Users` sulla root di `C:\`, lasciando sola lettura agli utenti standard e controllo completo a `SYSTEM` e `Administrators`.
2. **`C:\Users\Public` e altri volumi (`D:\`, ecc.):** impostare in sola lettura per `Users` / `Authenticated Users` per evitare che `labUser` salvi giochi o file condivisi al di fuori di `C:\Users\labUser`.

### B. Blocco rinomina del Cestino (mantenendo l'icona)

Poiché non esiste una GPO dedicata, ci sono due strade via registro/ACL:
- **Via ACL su `HKCU` (senza toccare `TrustedInstaller`):** creare la chiave
  ```text
  HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}
  ```
  e impostare i permessi in sola lettura (o negare scrittura a `labUser`), mantenendo il controllo completo a `Administrators` e `SYSTEM`. Il Cestino funziona normalmente, ma la rinomina non viene salvata.
- **Via `HKLM` (per tutta la macchina):** acquisire la proprietà da `TrustedInstaller` su
  ```text
  HKLM\SOFTWARE\Classes\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\ShellFolder
  ```
  e rimuovere il flag `SFGAO_CANRENAME` (`0x10`) dal valore `Attributes` (fa sparire la voce *Rinomina* e disabilita `F2`).

### C. I 5 fronti per bloccare nuovi giochi e programmi

1. **Eseguibili portatili e installer in `AppData`/`Downloads`/USB:**
   - Soluzione completa su Pro Education: **WDAC (App Control for Business)** consentendo l'esecuzione solo da `C:\Program Files\*`, `C:\Program Files (x86)\*`, `C:\Windows\*`.
   - Rinforzo rapido USB: `Removable Disks: Deny execute access` in MLGPO `Non-Administrators`.
2. **Microsoft Store e pacchetti `.msix`:**
   - Regole Packaged Apps in **WDAC**, oppure rimozione del pacchetto Store (`Remove-AppxPackage` / `Remove-AppxProvisionedPackage` per `Microsoft.WindowsStore`) se non serve al lab.
3. **Installer `.msi` per-utente:**
   - Impostare `DisableUserInstalls = 1` in `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`.
   - *Attenzione:* essendo in `HKLM`, se `LabAdmin` installa tramite `winget` un rarissimo pacchetto `.msi` disponibile solo in modalità `--scope user`, questa chiave lo bloccherà; le installazioni per-macchina (`--scope machine`) restano invece permesse.
4. **Script e interpreti (`cmd`, `powershell`, runtime):**
   - Bloccare `cmd.exe`, `powershell.exe`, `pwsh.exe` tramite MLGPO `Non-Administrators` (se non servono in aula) e regole script WDAC.
   - *Nota su Java/Python:* se `java.exe` è autorizzato in `Program Files` per motivi didattici, un file `.jar` (es. giochi Java) è letto come dato da `java.exe` e non viene fermato dal solo allowlisting sugli `.exe`.
5. **Browser (estensioni, PWA e giochi web):**
   - Policy `HKLM\SOFTWARE\Policies\...` per Chrome/Edge per bloccare estensioni (`ExtensionInstallBlocklist = ["*"]`) e installazione di PWA.
   - Per bloccare siti di giochi WebGL/HTML5 serve un filtro DNS/rete o firewall.

### D. Gestire `winget` senza bloccare `LabAdmin`

- **Cosa NON fare:** NON impostare `EnableAppInstaller = 0` in `HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller`, perché è una policy di macchina (`Computer Configuration`) e bloccherebbe `winget` anche a `LabAdmin` e agli script remoti.
- **Cosa fare invece:**
  1. In **MLGPO (`Non-Administrators`) → `Don't run specified Windows applications` (`DisallowRun`)**: aggiungere **`winget.exe`** e **`AppInstaller.exe`** (più eventuali terminali non necessari come `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wt.exe`). `LabAdmin` continuerà a usare `winget` senza limiti.
  2. *(Opzionale)* Se `LabAdmin` usa `winget` **solo** dal repository standard `winget` e non dalla sorgente `msstore`, è possibile aggiungere `EnableMicrosoftStoreSource = 0` in `HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` per impedire il download da Store tramite `winget`.

---

## 7. Shared PC Mode e nota su AD / Entra ID

### Cos'è Shared PC Mode (supportata su Pro Education)

È una modalità nativa (servizio `shpamsvc` + set di policy) pensata per PC condivisi. Si attiva senza Intune creando un pacchetto di provisioning `.ppkg` con *Windows Configuration Designer* (*Provision shared devices*) e installandolo da remoto con `Install-ProvisioningPackage`.

Parametri principali (CSP `./Vendor/MSFT/SharedPC/`):
- **`AccountModel`:**
  - `0` = **Solo Guest** (aggiunge alla schermata di login un account standard locale senza password).
  - `1` = Solo account di dominio (Active Directory / Microsoft Entra ID).
  - `2` = Dominio + Guest.
- **`DeletionPolicy`** (per account di dominio/Entra ID; gli account Guest vengono **sempre eliminati subito al logoff**):
  - `0` = eliminazione immediata al logoff;
  - `1` = eliminazione al raggiungimento della soglia spazio disco (`DiskLevelDeletion` / `DiskLevelCaching`);
  - `2` = soglia spazio disco o inattività (`InactiveThreshold`).
- **Altre impostazioni integrate:** disattiva *Fast User Switching*, applica policy didattiche (`SetEduPolicies`), può limitare la visibilità dello storage locale in Esplora File (`RestrictLocalStorage`), gestisce sospensione e finestre di manutenzione.

### Limiti importanti di Shared PC Mode

- **Non gestisce gli account locali già esistenti o creati manualmente (come `labUser`):** se tieni `labUser` con password, Shared PC Mode non lo resetterà al logoff. Per avere la cancellazione automatica senza script di reset dovresti far entrare gli utenti come **Guest** (senza password) oppure usare account **AD / Entra ID**.
- **Non sostituisce UWF:** file salvati fuori profilo (se le ACL non sono chiuse) o residui in `WindowsApps` possono comunque restare sul disco.
- **Test preventivo:** modifica molte impostazioni di sistema e disattivarla non sempre ripristina esattamente lo stato precedente; testare prima su una macchina cavia/VM.

### Nota sintetica su Active Directory (AD) e Microsoft Entra ID

- **Active Directory (on-premises):** con Windows Server è a pagamento (licenza Windows Server + CAL, con sconti accademici); esiste l'alternativa open source gratuita **Samba AD DC** su Linux.
- **Microsoft Entra ID (cloud):** ha una versione gratuita (**Entra ID Free** / **Microsoft 365 Education A1**, gratuito per scuole/università idonee) che permette il join dei PC Pro Education e l'uso di account personali con Shared PC Mode; la gestione centralizzata cloud (**Intune / MDM**) e i piani avanzati (Entra ID P1/P2, A3/A5) sono invece a pagamento.
- In workgroup, senza AD né Entra ID, tutta l'architettura **PowerShell + MLGPO + ACL** ha **costo zero**.

---

## 8. Checklist operativa consigliata per Windows Pro Education

### Fase 1 — Hardening una-tantum sulle macchine

1. **Filesystem (ACL):** togliere a `Authenticated Users` i permessi di scrittura/creazione cartelle sulla root di `C:\` (e altri dischi dati); mettere `C:\Users\Public` in sola lettura.
2. **MLGPO (`Non-Administrators`):**
   - Impostare sfondo fisso, tema fisso, `NoSaveSettings = 1` (ripristino icone/layout al logoff).
   - Limitare le Impostazioni con `SettingsPageVisibility` (`showonly:...` o `hide:lockscreen;personalization-background;themes;colors;regionlanguage;typing;...`).
   - Bloccare esecuzione da USB (`Removable Disks: Deny execute access`).
   - Bloccare `winget.exe`, `AppInstaller.exe` (e se non servono, `cmd.exe`, `powershell.exe`, `pwsh.exe`, `regedit.exe`) tramite `DisallowRun` / policy dedicate — **senza** usare `EnableAppInstaller = 0` in `HKLM`.
3. **Store / MSI / Eseguibili:**
   - Applicare `DisableUserInstalls = 1` (verificando che i software distribuiti da `LabAdmin` supportino l'installazione per-macchina).
   - Bloccare nuove app Store/eseguibili non approvati con **WDAC** (oppure rimuovere lo Store se non necessario).
4. **Cestino e layout tastiera (se necessario):**
   - Bloccare la rinomina del Cestino tramite ACL su `HKCU\...\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}` (o `Attributes` in `HKLM`).
   - Bloccare in sola lettura `HKCU\Keyboard Layout\Preload` dopo aver impostato il layout corretto.

### Fase 2 — Script di reset esteso di `labUser`

Quando si resetta `labUser` da `LabAdmin` (con `labUser` completamente disconnesso):
1. Rimuovere il profilo con `Get-CimInstance Win32_UserProfile ... | Remove-CimInstance`.
2. Svuotare `C:\$Recycle.Bin\<SID>` (e su eventuali altri volumi).
3. Verificare ed eliminare eventuali **Scheduled Tasks** creati o eseguiti nel contesto di `labUser`.
4. Verificare eventuali pacchetti AppX non-provisioned rimasti orfani se lo Store non è stato bloccato a monte.
