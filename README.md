# Image SBOM Catalog

Ein öffentlicher, wiederverwendbarer Katalog von CycloneDX-1.7-JSON-Software-Stücklisten (SBOMs) für öffentliche Container-Images.

## Ziel

Der Katalog soll Image-SBOMs eindeutig einem Image zuordnen: über Registry, Repository, den Digest des plattformspezifischen Manifests und die Plattform. So können Projekte vorhandene SBOMs wiederverwenden, statt sie für dasselbe Image erneut zu erzeugen.

Ein öffentlicher Scanner verarbeitet freigegebene Image-Aufträge. Bei Multi-Arch-Images kann er zusätzlich eine SBOM für ARM64 erstellen, sofern eine geeignete Variante verfügbar ist.

Die SBOMs sollen auch in privaten Kundenprojekten genutzt werden können, um daraus SBOMs für private Deployments zusammenzustellen. Kundenspezifische Deployment-SBOMs und Secrets gehören nicht in dieses öffentliche Repository.

## Status

Der Scanner-Kern und `.github/workflows/image-scan.yml` verbinden Issue-Annahme,
persistente Claims, Scans, Bundleprüfung und Katalog-Publikation. Der Workflow
ist erst nach Merge und administrativer Einrichtung und Prüfung der unten
beschriebenen Schutzmaßnahmen einsatzbereit; eine produktive End-to-End-Prüfung
hat nicht stattgefunden. Der separate manuelle Testworkflow veröffentlicht
nichts. Ein lokales Ergebnis ist **kein** Katalogeintrag.

## Lokaler Scan-Kern

Voraussetzungen sind Python 3.9 oder neuer, [Syft](https://github.com/anchore/syft)
und die [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli). Der Kern
wurde mit Syft 1.57.2 und CycloneDX CLI 0.33.1 geprüft. Syft wird ausdrücklich
mit `cyclonedx-json@1.7` aufgerufen; andere deklarierte Versionen werden
abgelehnt und das Ergebnis gegen das CycloneDX-1.7-Schema validiert. Ein Import
in die konkrete Dependency-Track-Instanz wurde noch nicht getestet.

```sh
python3 scanner/scan.py \
  --registry docker.io \
  --repository library/redis \
  --manifest-digest "$MANIFEST_DIGEST" \
  --platform linux/amd64 \
  --output /tmp/redis.cdx.json
```

`MANIFEST_DIGEST` muss ein vollständiger, plattformspezifischer SHA-256-Manifest-Digest
in Kleinbuchstaben sein; Tags und Index-Digests sind keine Scan-Eingabe. Es
werden ausschließlich `docker.io`, kanonische Repository-Namen mit Namespace
sowie `linux/amd64` und `linux/arm64` akzeptiert. `config/image-allowlist.json`
enthält die expliziten Freigaben; Namespace-Freigaben gelten nur für den jeweils
exakten Namespace. `docker.io/portainer/portainer-ce` ist als einzelnes
Repository freigegeben; dadurch werden andere Portainer-Repositories nicht
freigegeben. Die Datei ist vertrauenswürdige Konfiguration und darf nicht
durch Auftraggeber geändert werden können.

Für OCI-Deskriptoren und Image-Configs werden fehlende bzw. leere Varianten
sowie die Basisvarianten `amd64/v1` und `arm64/v8` auf die jeweiligen Zielwerte
abgebildet. Für ARM64 werden auch die gleichbedeutenden Schreibweisen `8` und
`v8.0` berücksichtigt, entsprechend der
[containerd-Plattformnormalisierung](https://github.com/containerd/platforms/blob/main/database.go).
Andere Varianten und nicht leere OS-Versions- oder Feature-Angaben
lassen sich im vereinbarten Schlüssel nicht abbilden und werden abgelehnt.
Bei einem Index mit mehreren ARM64-Varianten wird ausschließlich eine eindeutig
geeignete Basisvariante gewählt; gibt es nur nicht abbildbare ARM64-Varianten,
wird ein Fehler statt „nicht vorhanden“ gemeldet.

Syft liest direkt aus der Registry und verwendet ein frisches HOME ohne
Registry-Zugangsdaten. Vor der lokalen Ausgabe prüft der Kern den
Manifest-Digest, den daran gebundenen Config-Digest, Betriebssystem und
Architektur, die Image-Identität in beiden Scanner-Ausgaben sowie das
CycloneDX-JSON-Schema mit der CLI. Die geprüfte Plattform wird als
`image-sbom-catalog:platform`-Property der SBOM-Komponente hinzugefügt.
Erst danach wird die Ausgabedatei atomar
ersetzt. Das bedeutet weder, dass der Scan hermetisch ist, noch dass die
lokale Datei im öffentlichen Katalog veröffentlicht wurde.

Tests: `python3 -m unittest discover -s tests -v`.

Die Composite Action in `action.yml` führt diesen Einzel-Scan ebenfalls aus.
Syft und die CycloneDX CLI müssen vorher vertrauenswürdig installiert werden.
Ihre Outputs `sbom-path` und `syft-path` zeigen ausschließlich auf temporäre
lokale Dateien desselben Scans; `syft-path` enthält auch das für die
Digestprüfung verwendete Manifest und die Config. Die Dateien werden einzeln
ersetzt und dürfen nur nach erfolgreichem Action-Abschluss verwendet werden.
Die Action veröffentlicht keinen Katalogeintrag. Fehlgeschlagene Scans werden
nach einer und zwei Minuten erneut versucht; nach drei Fehlschlägen schlägt die
Action sichtbar fehl. Eine abgebrochene Action setzt diese Versuche nicht fort.
Der Issue-Workflow deaktiviert die lokalen Wiederholungen und verwendet
stattdessen persistente Versuche in neuen Workflow-Runs.

## Issue-Aufträge

Ein Issue kann direkt den Scan auslösen; die separate Auftraggeber-App
benötigt dafür kein `contents: write`. Als verbindliche Schnittstelle akzeptiert
`python3 -m scanner.request` auf stdin ausschließlich ein JSON-Objekt mit
`registry`, `repository`, `manifest-digest`, `platform` und optional
`index-digest`. Alle Werte sind Strings. Zusätzliche oder doppelte Felder,
Tags und nicht freigegebene Repositories werden abgewiesen. Das Programm
gibt nur den validierten Auftrag aus. Diese Validierung ist vor der
Veröffentlichung eines Issues erforderlich: Ein öffentliches Issue zeigt
seinen Inhalt bereits vor einer serverseitigen Prüfung. Es darf keine
Kundenidentitäten, PR-Bezüge, Tags oder Secrets enthalten.
Ein bestimmter Issue-Titel wird vom automatischen Intake derzeit nicht
erzwungen; auch der Titel muss deshalb von der Auftraggeber-App vor dem
öffentlichen POST auf unbedenklichen Inhalt begrenzt werden.

`python3 -m scanner.issue` prüft ein
`issues.opened`-Ereignis anhand der konfigurierten numerischen
`SCANNER_REQUESTER_BOT_ID`. Ohne korrekt konfigurierte Bot-ID oder bei
anderem Sender/Autor wird es abgelehnt. Die Prüfung nach Erstellung ersetzt
nicht die notwendige Prüfung vor dem öffentlichen POST.
Ein GitHub-App-Installationstoken kann den Issue-Workflow auslösen; durch das
`GITHUB_TOKEN` erzeugte `issues.opened`-Ereignisse lösen ihn
[nicht aus](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow).

Der Index-Kern kann aus einem per Digest fixierten Docker-Hub-Index ein
zusätzliches ARM64-Manifest ermitteln. Er prüft den Index-Digest und die
Zugehörigkeit des angefragten Manifests; mehrere unterschiedliche ARM64-
Kandidaten gelten als mehrdeutig und werden nicht automatisch ausgewählt.
Der Kern startet derzeit selbst keinen Scan und verwaltet keinen Status.
`scanner.plan.plan_requests` kann validierte Aufträge deterministisch planen:
Identische Image-/Manifest-/Plattform-Scans teilen sich einen Schlüssel,
unterschiedliche Index-Digests bleiben eigenständige Zusatzaufgaben. Dieser
Plan allein speichert keinen Zustand und dedupliziert keine laufenden Jobs.
`scanner.state` enthält Zustandsübergänge für Issue-Nummern, gemeinsame
Scanidentitäten, getrennte Indexauflösung und ARM-Scans, Wiederholungsfristen
und Claim-Tokens. Das Modell ist noch kein abgestimmtes öffentliches
Statusschema. `scanner.intake` verbindet die Validierung eines
authentifizierten Eröffnungsereignisses mit diesen Übergängen; die Authentizität
des Ereignisses muss der Aufrufer sicherstellen. Das interne Format ist
Version 3; ältere Versuchsdaten werden nicht automatisch migriert und
fail-closed abgewiesen.

`scanner.git_store` enthält einen Daten-Branch-Speicher mit
GitHub.com-API-Adapter. Er kann Issue-Status per erwarteter Commit-ID
konflikterkennend schreiben und Scan-Status und SBOM in einem Commit ablegen.
`scanner.intake.persist_opening` verwendet diesen Speicher für idempotente
Eröffnungsereignisse und gemeinsame Scanidentitäten. Claims, Wiederholungen,
Recovery, manueller Neustart und getrennte Index-/ARM-Status können ebenfalls
gegen den erwarteten Head gespeichert werden. Die Index-Mutation prüft ihre
Herkunft und die Zugehörigkeit eines ARM-Digests nicht selbst. Neben Tests mit
GitHub-/HTTP-Nachbildung wurden Adapter und Speicher einmal gegen GitHub auf
einem temporären Test-Branch getestet (siehe unten). Der Issue-Workflow
verwendet den Git-Push-Adapter; der gesamte produktive Ablauf und die
betriebliche Einrichtung wurden noch nicht auf GitHub geprüft.

## Manueller Read-only-Test mit einem eigenen Issue

`.github/workflows/manual-scan-test.yml` ist ein **separater manueller Test**,
kein produktiver Auftragsweg. Nur GitHub-Nutzer `Alanin` (fest geprüfte
numerische User-ID `1335755`) darf ihn starten und muss selbst Autor des
ausgewählten offenen Issues sein. Titel: exakt `[SBOM TEST]`. Ein PR, ein
Bot-Autor, ein anderer Nutzer, eine fehlende Bestätigung oder ein Run-Rerun
wird abgelehnt. Zum Wiederholen einen neuen Dispatch starten.
Die ID wurde über die öffentliche GitHub-User-API ermittelt; weitere Nutzer
erfordern eine geprüfte Codeänderung, keine frei eingebbare ID.

1. Im Repository ein offenes Issue mit Titel `[SBOM TEST]` erstellen. Den Body
   **ohne Markdown-Codeblock** als reines JSON eintragen, beispielsweise:

   ```json
   {
     "registry": "docker.io",
     "repository": "opensearchproject/opensearch",
     "manifest-digest": "sha256:acc1f30665727eb5d186fd15f40079615e1c9a0ee9fd3db3a8180f41d9982f51",
     "platform": "linux/amd64"
   }
   ```

   Dies ist ein zuvor gescanntes AMD64-Manifest, kein aktueller Tag. Alternativ
   einen anderen freigegebenen plattformspezifischen Digest angeben. Dieser
   Einzelplattform-Test akzeptiert bewusst keinen `index-digest`.
2. **Bereitstellungsvoraussetzung:** GitHub registriert `workflow_dispatch`
   erst, wenn die Workflowdatei auf dem Default-Branch vorhanden ist.
   Ein Push nur auf den PR-Branch macht diesen neuen Workflow daher noch
   nicht startbar. Die Bereitstellung auf `main` erfordert eine separate
   Freigabe bzw. einen Merge; sie wird durch diese Implementierung nicht vorgenommen.
3. Nach dieser Bereitstellung unter Actions → **Manual image SBOM test
   (read-only)** → Run workflow den geprüften Branch (`main` oder
   `alanin-oeffentlicher-image-scanner`) wählen, Issue-Nummer eintragen und die
   Read-only-Bestätigung aktivieren. Alternativ, `123` durch die echte Nummer ersetzen:

   ```sh
   gh workflow run manual-scan-test.yml \
     --repo studio1gmbh/image-sbom-catalog \
     --ref alanin-oeffentlicher-image-scanner \
     -f issue_number=123 -f confirm=true
   ```

Der Eingang liest **den zum Abrufzeitpunkt aktuellen Issue-Body**, auch nach
Edits, ausdrücklich als manuellen Testinput. Er wird nie als ursprüngliches
Bot-Ereignis oder Recovery-Nachweis verwendet. Strenge JSON-/Allowlist-Prüfung,
digestgebundener Scan und CycloneDX-1.7-/OCI-Prüfung bleiben unverändert.
Ein separater Read-only-Job prüft die direkt vom Scan-Job übergebene
Same-Run-Artefakt-ID, GitHub-Run-/Job-Metadaten, Archivhash und Bundle-Inhalt.
Nach erfolgreicher Prüfung liegt `sbom.cdx.json` als Rohdatei-Artefakt vor;
das Scan-Bundle ist bis dahin nicht als validiert zu betrachten. Artefakte
sind öffentlich und werden nach einem Tag gelöscht.

Alle Jobs besitzen ausschließlich Leserechte (`contents: read`, im
Eingangsjob zusätzlich `issues: read`, im Prüfjob `actions: read`);
verwendet wird nur das kurzlebige `github.token`, keine konfigurierten Secrets.
Der explizite Artefakt-Upload ist der einzige Ergebnis-Schreibweg.
Ein grüner Testlauf bedeutet **nur Scan und Artefaktprüfung**, keinen
Katalog-/Status-Erfolg. Kein Publisher, Datenbranch, Issue-Kommentar oder
dauerhafter Auftragsstatus wird geschrieben. Der Test autorisiert keinen
Commit für die Produktion und ersetzt weder Branchschutz noch eine
unabhängige Herkunftsfreigabe oder die Schutzvoraussetzungen des Issue-Workflows.
Dieser manuelle Gesamtworkflow wurde lokal mit Fake-API-/Bundle-Tests geprüft,
aber noch nicht auf GitHub ausgeführt.

## Noch offen

Ein erfolgreicher lokaler Scan belegt weder eine öffentliche Veröffentlichung
noch den produktiven Betrieb von Recovery, Status oder zusätzlichen ARM64-Scans.
Schutz von `main` und der Workflow-/Scanner-Konfiguration sowie der
Publisher-Schreibweg müssen vor einer produktiven Aktivierung eingerichtet
und unabhängig überprüft werden.

## Schutz und Veröffentlichung

Der separate Daten-Branch `catalog-data` war bei der letzten Prüfung noch nicht eingerichtet. Die Auftraggeber-App
erhält ausschließlich Issue-Rechte. Der Scan läuft auf einem getrennten,
frischen Runner ohne Schreibrechte, Publisher-Schlüssel oder Registry-Secrets.
Eingaben und Index werden erneut geprüft; weder Issue-Inhalt noch ein
Scan-Artefakt darf als Code oder Shell-Skript ausgeführt werden. Der
Publisher läuft getrennt und verwendet nur überprüfte Workflow-Versionen
und gepinnte Abhängigkeiten.

Für `main` sind ein durchgesetztes Branch-Ruleset, Änderungen über PR mit
verpflichtender Prüfung und Schutz für Workflow, Scanner, Allowlist und
Schutzkonfiguration vorzusehen. `main` erhält keinen Publisher-Bypass; für den
Daten-Branch ist eine eigene Regel mit einem separat vertrauenswürdigen
Publisher vorzusehen. `contents: write` bleibt repositoryweit, nicht auf den
Daten-Branch oder Ergebnisdateien beschränkt. Andere relevante Refs müssen
ebenfalls geschützt werden, und kein Workflow darf fremdsteuerbaren Code aus
dem Daten-Branch oder anderen schreibbaren Branches ausführen.
[GitHub-Rulesets und Bypass-Regeln](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
ersetzen keine Prüfung der tatsächlich wirksamen Regeln und Berechtigungen.

Für die spätere Freigabe müssen auch Erstellung, Änderung und Löschung
anderer Branches und Tags abgedeckt sein, nicht nur bereits vorhandene Refs.
Die Publisher-App darf keinen Bypass auf `main` oder ausführbaren Refs haben.
Der Schreibzugang zum Daten-Branch setzt gesonderte Regeln und einen
vertrauenswürdigen Publisher voraus; dabei müssen direkte und über Rollen
oder Teams gewährte Bypass-Rechte berücksichtigt werden. Ein Ruleset-Bypass
gilt für das ganze Ruleset, nicht nur für einen einzelnen Pfad. Insbesondere
sind ungeschützte Dispatch-Refs oder Umgebungen mit Publisher-Secrets keine
sichere Alternative. Konkrete Regeln und deren Durchsetzung einschließlich
Organisationsregeln müssen administrativ geprüft werden.
Die [Rulesets-API](https://docs.github.com/en/rest/repos/rules) liefert
`bypass_actors` nur einem Aufrufer mit Schreibrecht auf das Ruleset. Ein
Publisher-Token mit lediglich `contents: write` kann deshalb die Abwesenheit
eines Bypass nicht anhand fehlender Felder nachweisen. Schreibrechte auf
Rulesets dürfen nicht zur Selbstprüfung an den Publisher vergeben werden;
eine unabhängige administrative Prüfung und laufende Überwachung bleiben nötig.

### Administrative Voraussetzungen vor einer Aktivierung

Read-only-Abfrage vom 10.12.2026: Für `main` und `catalog-data` meldete die
Regel-API keine wirksamen Regeln; `catalog-data` existierte nicht. Es waren
keine Environments eingerichtet. Das Repository meldete für `GITHUB_TOKEN`
standardmäßig Schreibrechte und erlaubte Actions das Erstellen und
Genehmigen von PRs. Actions waren ohne Einschränkung zulässig; eine
verpflichtende SHA-Pinnung war nicht eingestellt. Das ist eine Momentaufnahme,
keine Freigabe.

Vor produktiver Nutzung sind mindestens folgende Punkte unabhängig zu prüfen
und nach ausdrücklicher Freigabe administrativ einzurichten:

1. **Identitäten:** Eine nur für Issue-Aufträge berechtigte App mit fester
   numerischer Bot-User-ID und ohne Contents-Schreibrecht; eine separate,
   ausschließlich für dieses Repository installierte Publisher-App mit
   `contents: write`, ohne Workflows- oder Ruleset-Verwaltungsrecht. Ob die
   benötigten GraphQL-Mutationen beziehungsweise Git-Pushes mit dem konkreten
   Installationstoken und allen geltenden Regeln funktionieren, ist praktisch
   zu testen. App-ID,
   Installations-ID und Bot-User-ID sind unterschiedliche Kennungen und
   müssen jeweils eindeutig administrativ zugeordnet werden.
2. **Refs:** `main` nur über geprüfte PRs änderbar, ohne Publisher-Bypass.
   Erstellung, Änderung und Löschung aller anderen ausführbaren Branches und
   Tags so schützen, dass der Publisher dort keinen fremden Code einbringen
   oder ausführen lassen kann. `catalog-data` separat initialisieren und
   Zugriffe beschränken: Ein Ruleset kann Updates für den Publisher per
   Bypass erlauben; eine davon unabhängige, ebenfalls aktive Regel muss
   Löschung und nicht-fast-forward Updates ohne Publisher-Bypass verbieten.
   GitHub [aggregiert mehrere Rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets#how-rulesets-interact-with-each-other)
   für denselben Ref; ein Bypass darf nicht auf die zweite Regel ausgedehnt
   werden.
   Die tatsächliche Kombination einschließlich Organisationsregeln und
   indirekter Rollen-Bypässe ist zu testen.
3. **Environment und Actions:** Publisher-Schlüssel ausschließlich in einem
   geschützten Environment, mit explizit ausgewähltem Branch `main` und ohne
   Tag-Muster; keine Repository-/Org-Secrets mit gleichwertigen Rechten.
   `Protected branches only` genügt nicht: Ohne Branch-Protection lässt
   GitHub laut [Dokumentation](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#deployment-branches-and-tags)
   alle Branches zu. Den Actions-Standard auf minimale Rechte setzen und
   PR-Erstellung/-Genehmigung deaktivieren, falls nicht anderweitig benötigt.
   Das allein begrenzt ausdrücklich angeforderte Workflow-Rechte **nicht**:
   Schreibberechtigte können laut [GitHub](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository#configuring-the-default-github_token-permissions)
   `permissions` in Workflow-Dateien anpassen. Ausführbare Refs und deren
   Token-/Secret-Zugriff müssen deshalb zusätzlich abgesichert sein. Ein
   `main`-Environment erlaubt für sich allein auch keinen ungeprüften
   `pull_request_target`-Workflow oder Checkout von PR-, Daten- oder
   sonstigem fremdsteuerbarem Code im privilegierten Job.

Für eine spätere Freigabe kommen insbesondere zwei Ansätze infrage:

1. Eine administrative Prüfung bestätigt Rulesets und Bypass-Rechte,
   App-Installation und ein Publisher-Environment, das ausschließlich
   `main` und keine Tags zulässt. Ein vertrauenswürdiger Same-Run-Job erhält
   daraus erst nach den Prüfungen das Publisher-Token; Ruleset- und
   Environment-Änderungen werden unabhängig überwacht. Die initiale Prüfung
   ist kein automatischer Nachweis, dass eine spätere Änderung unterblieben ist.
2. Eine getrennte, vertrauenswürdige Kontrollinstanz prüft Rulesets und
   Bypass-Rechte mit den dafür nötigen Rechten und stellt dem Publisher eine
   kurzlebige Freigabe für einen konkreten Lauf und Commit aus. Ihre
   Absicherung und Widerrufsstrategie müssen separat entworfen werden.

In beiden Fällen kann GitHub die Regelprüfung und den Daten-Commit nicht als
eine gemeinsame Transaktion garantieren; Administratoren und Änderungen an
der Kontrollinstanz bleiben Teil der Vertrauensbasis. Ein separates
Daten-Repository würde das repositoryweite `contents: write` vom Scanner-Code
trennen, weicht aber vom beschlossenen Daten-Branch ab und ist nicht beauftragt.
Keiner dieser Ansätze ist hier aktiviert oder bereits betrieblich nachgewiesen.

Für die weitere Umsetzung wurde **Ansatz 1** gewählt: unabhängige
administrative Prüfung und laufende Überwachung als Vertrauensannahme. Der
Publisher soll ausschließlich das Environment `catalog-publisher` auf
`main` verwenden. Der Issue-Workflow prüft mit `scanner.environment_guard`
in einem separaten Read-only-Job, ob das Environment existiert und genau eine
explizite Branch-Policy `main` ohne Tag- oder weitere Muster enthält. Diese
Prüfung verlangt zusätzlich aktive PR-Review-, Lösch- und Rewind-Regeln für
`main` sowie eine aktive gemeinsame Lösch-/Rewind-Regel für `catalog-data`.
Diese Prüfungen ersetzen weder die unabhängige Prüfung der Repository-/
Organisationsregeln und Bypässe noch den Schutz des App-Schlüssels.
Insbesondere sind API-Prüfung, Secret-Freigabe und Push nicht atomar; eine
nachträgliche oder parallele Regeländerung bleibt ein Betriebsrisiko. Bei
fehlender Policy oder API-Fehler schlägt die Prüfung fehl. Ein nicht
eingerichtetes Environment allein ist kein Schutz: GitHub kann beim ersten
Workflow-Bezug ein Environment automatisch anlegen.

### Administrative Voraussetzungen vor Aktivierung

1. Scanner- und Workflow-Code auf `main` unabhängig prüfen und über geschützte
   PRs freigeben. Direkte Änderungen oder unkontrollierte Bypässe für `main`,
   Workflow-Dateien, Scanner-Code, Allowlist und Action-Abhängigkeiten
   ausschließen. Alle Repository- und Organisationsregeln samt Bypass-Akteuren
   unabhängig prüfen und laufend überwachen.
2. `catalog-data` initialisieren und gegen Löschen, Rewinds und nicht
   autorisierte Änderungen schützen. Ausschließlich der dedizierten
   Publisher-App den zum normalen Git-Push nötigen Zugriff erlauben; eine
   etwaige Bypass-Ausnahme auf diese App und diesen Ref beschränken. Die
   tatsächlich wirksame Kombination aus Regeln und App-Installation vor Betrieb
   unabhängig prüfen. Signaturpflichten müssen zum unsignierten Git-Push passen.
3. Das Environment `catalog-publisher` **vorher** mit ausschließlich der
   Branch-Policy `main` einrichten und den Publisher-App-Key nur dort als
   `CATALOG_PUBLISHER_APP_PRIVATE_KEY` hinterlegen. `CATALOG_PUBLISHER_APP_ID`
   muss in diesem Environment verfügbar sein. Keine gleichnamigen schwächer
   geschützten Secrets oder weiteren erlaubten Refs vorsehen.
4. Die separate Auftraggeber-App ausschließlich mit benötigtem Issues-Zugriff
   installieren und ihre numerische **Bot-User-ID**, nicht App- oder
   Installations-ID, als Repository-Variable `SCANNER_REQUESTER_BOT_ID`
   setzen. Die Publisher-App benötigt `contents: write` für dieses Repository,
   keine Issues-Schreibrechte; ihr privater Schlüssel darf nicht außerhalb
   des geschützten Environments verfügbar sein.
5. Regel-API-Lesbarkeit, Environment-Freigabe, App-Token, Datenbranch und den
   vollständigen Ablauf separat unter genehmigten Testbedingungen prüfen.
   Die Code-Prüfungen erkennen fehlende sichtbare Regeln, beweisen aber weder
   Bypass-Freiheit noch Secret-Scope oder fortbestehenden Schutz. API-Prüfung,
   Secret-Freigabe und Push sind nicht atomar. Eine administrative Einrichtung
   oder produktive Erprobung ist durch diesen Code nicht erfolgt.

Für einen manuellen Worker-Start in **Actions → Image SBOM catalog worker →
Run workflow** den Branch `main` und `kind=drain` wählen; `key` leer und
`confirm` ausgeschaltet lassen. Alternativ:

```sh
gh workflow run image-scan.yml --ref main -f kind=drain
```

Jeder neue Lauf beansprucht wie der Schedule höchstens eine bereits dauerhaft
angenommene, fällige Pending-Aufgabe; für weitere Aufgaben sind weitere neue
Läufe nötig. Er kann abgelaufene Claims wiederherstellen, umgeht aber weder
Retry-Fristen noch aktive Leases, Allowlist, Schutzprüfungen oder die
begrenzte Writer-Queue. Ein erfolgreicher No-Work-Lauf belegt nicht, dass die
gesamte Warteschlange abgeschlossen ist. Nicht angenommene Opening-Ereignisse
werden dadurch nicht wiederhergestellt.

Für einen gezielten manuellen Neustart wird auf `main` ein neuer
`workflow_dispatch` mit `kind` (`scans` oder `indexes`), dem vollständigen
Schlüssel aus `state/state.json` und `confirm=true` ausgelöst. Das gilt nur für
endgültig fehlgeschlagene Aufgaben. Für beide Varianten muss GitHub den
Dispatch autorisieren und der authentische Absender ein Mensch sein. Eine
Neuauflage einzelner Jobs desselben Runs wird abgewiesen.

### Abschluss von Auftrags-Issues

Nach einem erfolgreichen Lauf reserviert ein separater Job höchstens ein
gespeichertes Issue per CAS auf `catalog-data`. Dafür müssen der primäre Scan
und ein gegebenenfalls angeforderter Index samt ausgewähltem ARM-Scan
erfolgreich sein; kein passendes ARM-Manifest ist ebenfalls ein gültiges
Indexergebnis. An einem festen Datencommit prüft der Job Formatmarker, Record
und tatsächliche SBOM-Bytes einschließlich SHA-256 für alle nötigen Scans.
Der Commit, die gespeicherte Auftragsbindung und die getrennten Prüfungen
belegen Konsistenz, keine unabhängige kryptographische Herkunft. Geschützte
Refs, autorisierte Publisher und der geprüfte Workflow bleiben Vertrauensannahmen.

Ein isolierter Job mit `contents: read` und `issues: write`, ohne Publisher-Key,
prüft den gespeicherten Auftrag, Bot-Autor und unveränderten Issue-Body. Er
kommentiert mit Links auf die geprüften SBOM-Dateien am festen Commit und
schließt erst nach Bestätigung des genau passenden GitHub-Actions-Bot-Kommentars.
Er verwendet keine Inhalte des Issue-Bodys als auszuführenden Code und verändert
den Body nicht. Die Publisher-App behält ausschließlich `contents: write`.
Das ausdrücklich angeforderte `GITHUB_TOKEN`-Recht `issues: write` muss durch
alle wirksamen Repository-, Organisations- und Ereignisregeln tatsächlich
verfügbar sein; dies ist nicht durch den Actions-Standard allein nachgewiesen.

Ein unveränderlicher Intent wird **vor** dem Kommentar-POST gespeichert. Nur
der direkte Nachfolgejob des erfolgreichen Reservierungslaufs darf posten;
spätere Läufe suchen ausschließlich lesend nach dem exakten Bot-Kommentar.
Bei unklarem Ausgang, auch nach einem Absturz vor dem POST, bleibt das Issue
offen und der Lauf meldet einen Fehler. Betreiber müssen den Kommentar und
den Abschluss manuell prüfen und gegebenenfalls selbst nachholen; ein fehlender
Kommentar beweist nicht, dass ein alter POST nicht noch wirksam werden kann.
Abschluss und Kommentar sind nicht atomar; ein bereits bestätigter Kommentar
erlaubt einen erneuten Schließversuch. Auch Datencommit, Issue-Prüfung und
GitHub-Issue-Mutation sind keine gemeinsame Transaktion. Falls GitHub denselben
Job innerhalb einer Attempt mehrfach ausführt, sind doppelte Kommentare
möglich; dafür ist keine Eintrittswahrscheinlichkeit bekannt. Kommentar- und
Issue-Listen werden vollständig bis zu einer Grenze geprüft; bei Fehlern oder
Überschreitung wird nicht geschlossen. Schedules verarbeiten bei Erfolg
weitere Intents und deduplizierte Issues, jedoch höchstens einen neuen Intent
pro Lauf.

Das separate Ledger `state/issue-closures.json` enthält unveränderliche Intents;
das State-Version-3-Format bleibt unverändert. Ältere Publisher erhalten beim
Schreiben nicht veränderte Git-Dateien und damit auch das Ledger. Konkurrierende
Schreibvorgänge werden über den Daten-Head-CAS abgegrenzt. Ein Zurücksetzen
des Datenbranchs bleibt unzulässig.

Für die dauerhafte Issue-Annahme wiederholt `scanner.intake.persist_opening`
eindeutig abgelehnte CAS-Konflikte begrenzt nach erneutem Lesen und
Validieren. Bei unklarem Schreibausgang meldet es Erfolg nur nach Readback der
exakten dauerhaften Issue-/Auftragsbindung. Fehlt diese, darf dasselbe
authentifizierte Originalereignis nach erneutem Lesen und Planen begrenzt
wiederholt werden; ein aktueller Issue-Body wird nie als Ersatz für das
Originalereignis verwendet. Sind die Versuche erschöpft oder wurde `dispatch`
vor der Bindung abgebrochen, bleibt der Workflow fehlgeschlagen. Der Schedule
kann das nicht persistierte Eröffnungsereignis nicht rekonstruieren; erforderlich
ist ein vertrauenswürdiger Original-Delivery-Datensatz oder ein vom
Auftraggeber erneut validiertes Bot-Issue.
Auch beim manuellen Neustart wird ein unklarer Ausgang anhand des
gespeicherten Aufgabenstatus geprüft: Erfolg erfordert den exakten
zurückgelesenen Neustart; bleibt dieselbe Aufgabe unverändert, wird nach
Readback begrenzt erneut versucht. Ein geänderter Fence wird nicht wiederholt.
Die Übergabe `scanner.staging_handoff.read_verified_sbom` liefert die im
selben geöffneten Dateideskriptor gehashten Bytes, ohne die Datei für eine
spätere Verarbeitung erneut zu öffnen. Der Issue-Workflow verwendet beide
Bausteine; der ältere `scanner.publisher` bleibt ausdrücklich gesperrt und
wird von diesem Workflow nicht verwendet.

Für Recovery wurde ein GitHub-Actions-`schedule` mit mindestens fünf Minuten
gewählt; GitHub kann Starts verzögern oder auslassen. Die 60/120 Sekunden
bleiben daher früheste Retry-Zeitpunkte, keine Startgarantie.
`scanner.recovery.recover_with_github_clock` liest die Zeit aus dem
authentifizierten GitHub-HTTPS-`Date`-Header und widerruft ausschließlich
beobachtete, abgelaufene Claims über den persistierten CAS. Konflikte werden
begrenzt neu gelesen; ein zwischenzeitlich neuer Claim wird im selben Lauf
nicht widerrufen. Bei unklarem Schreibausgang wird frisch gelesen: Ist der
exakte alte Fence noch aktiv, wird dessen idempotente Widerrufung begrenzt
wiederholt; ein verschwundener oder ersetzter Fence wird nicht erneut
widerrufen. Die Uhr dient der Fälligkeit, der CAS dem Fencing; GitHub-Uhr,
geschützter Datenbranch und Verbot von Rewinds bleiben Vertrauensannahmen.
Der Schedule startet alle fünf Minuten einen neuen Dispatcher-Run. Dieser
bearbeitet höchstens eine fällige Aufgabe; weitere Aufgaben warten auf einen
späteren Run. Fällige Scans und Indexauflösungen werden nach Fälligkeit und
Erstellungszeit gewählt, damit neuere Scans ältere Indexaufgaben nicht
verdrängen. Ein vollständiger Recovery- und Veröffentlichungsablauf ist noch
nicht live bestätigt.
Ein vorhandener Datenbranch ohne Statusdatei schlägt beim Schedule
fail-closed fehl; das erste authentifizierte Issue kann den leeren Status
initialisieren. Eine später fehlende Statusdatei ist kein Nachweis einer
leeren Warteschlange.

Die nachgelagerten Jobs übersteuern GitHubs implizite Skip-Propagation mit
`!cancelled()` und prüfen ihre direkten Ergebnisse und erforderlichen Outputs.
Der `result`-Job läuft mit `always()` und prüft `publish`, `commit-index`,
`reserve-issue` sowie die übrigen erforderlichen Ergebnisse; wird einer dieser
Writer wegen voller Concurrency-Queue abgebrochen, endet der Workflow deshalb
als fehlgeschlagen. `record-failure` reagiert nur auf fehlgeschlagene, nicht
auf abgebrochene Jobs. Bei abgebrochenem `publish` oder `commit-index` bleibt
der Scan-/Index-Claim daher running und wird erst nach Ablauf seiner
zweistündigen Lease durch einen späteren Schedule-Run wiederhergestellt; die
60/120-Sekunden-Wiederholungsfrist und die Fünf-Minuten-Schedule sind keine
Startgarantie. Wird `reserve-issue` abgebrochen, bleibt der Issue-Abschluss
offen; ein späterer Schedule versucht Reservation und Abstimmung erneut.
Wird `dispatch` vor der dauerhaften Opening-Bindung abgebrochen, gibt es
dagegen keinen automatischen State-Recovery-Pfad für dieses Ereignis. Ein
fehlender erforderlicher Output verhindert die Veröffentlichung und
führt ebenfalls zu einem fehlgeschlagenen Ergebnis; ohne explizit
fehlgeschlagenen Job bleibt der Claim bis zur Recovery bestehen. Der Index-Output darf
leer sein, wenn keine passende ARM-Variante gefunden wurde. Der Abschlussjob
meldet nur einen erfolgreichen No-Work-Run bei erfolgreichem Preflight und
Dispatcher und dem expliziten Output `ready=false`. Die Job-Semantik und der
vollständige Ablauf müssen nach Bereitstellung weiterhin unter genehmigten
GitHub-Livebedingungen geprüft werden.

Für die vereinbarte Leseschnittstelle auf `catalog-data` erzeugt `scanner.catalog.sbom_path`
den Pfad `sboms/<registry>/<repository>/sha256-<vollständiger-digest>/<os>/<arch>.cdx.json`.
Der Helfer allein veröffentlicht nichts. Der interne Status liegt unter
`state/state.json` auf `catalog-data` und hat Formatversion 3.

### Consumer-Vertrag v1

Dieser Vertrag gilt für den Datenbranch `catalog-data`, sobald der Scanner
eingerichtet und unabhängig freigegeben ist. Seine Feldnamen, Bedeutung und
Pfade sind für v1 fest; inkompatible Änderungen benötigen eine neue Version.
`state/state.json` bleibt intern und ist kein Consumer-Vertrag.

Der Initialisierungsmarker `catalog/v1/format.json` enthält exakt die
UTF-8-Bytes `{"version":1}` gefolgt von einem Zeilenumbruch. Pro Scanidentität
existiert höchstens ein UTF-8-JSON-Dokument unter
`catalog/v1/records/docker.io/<repository>/~/sha256-<64hex>/linux/<arch>.json`.
`<repository>` ist der kanonische, unveränderte Docker-Hub-Repository-Pfad,
`<64hex>` der vollständige plattformspezifische Manifest-SHA-256 in
Kleinbuchstaben und `<arch>` ist `amd64` oder `arm64`. ARM- und AMD64-Scans
sind eigenständige Identitäten; ein Index-Digest ist keine Scanidentität.
Der feste Trenner `~` ist kein gültiges Repository-Segment und verhindert
Pfadkollisionen bei unterschiedlich tiefen Repository-Namen.
Ein Dokument hat höchstens 2.048 Bytes, keine doppelten JSON-Schlüssel und
ausschließlich die folgenden Felder:

```json
{
  "version": 1,
  "identity": {
    "registry": "docker.io",
    "repository": "library/redis",
    "manifest-digest": "sha256:<64 lowercase hex characters>",
    "platform": "linux/amd64"
  },
  "status": "succeeded",
  "sbom": {
    "path": "sboms/docker.io/library/redis/sha256-<64 lowercase hex characters>/linux/amd64.cdx.json",
    "sha256": "sha256:<64 lowercase hex characters>"
  }
}
```

`identity` enthält genau diese vier Stringfelder. `status` ist `pending`,
`running`, `failed` oder `succeeded`. Nur `succeeded` enthält das Feld
`sbom`, bestehend aus exakt `path` und `sha256` der **exakten Dateibytes**.
Der Pfad muss exakt aus der Identität abgeleitet sein. `pending` und `running`
bedeuten nicht fertig; `failed` ist nach drei Versuchen terminal, kann aber
durch manuellen Neustart wieder `pending` werden. Bei diesen drei Status darf
`sbom` nicht vorhanden sein; eine eventuell ältere Datei ist kein aktueller
Erfolg. Fehlerursachen, Issue-, PR- oder Kundendaten werden nicht ausgegeben.
Indexauflösung und aggregierter Auftragsstatus sind nicht Teil von v1; ein
fehlender ARM-Datensatz beweist daher nicht, dass ARM nicht verfügbar ist.
Ein unverträglicher Datenbranch ohne v1-Marker wird nicht still migriert.

### DTrack-Varianten und Backfill

Für Dependency-Track bleibt jede vollständige SBOM bytegenau unter ihrem
bisherigen Pfad und in ihrem bisherigen Record. Die bereinigte Variante wird
separat unter demselben Identitätspfad mit dem Dateinamen
`<arch>.dtrack.cdx.json` abgelegt; ihr Erfolgsrecord liegt parallel unter
`catalog/v1/dtrack-records/` und verwendet dasselbe v1-Erfolgsschema
`{version,identity,status,sbom:{path,sha256}}`. Bestehende Full-Records
erhalten keine zusätzlichen Felder. Die Projektion entfernt CycloneDX-Dateien
ohne PURL, CPE oder SWID und bereinigt Referenzen auf entfernte Komponenten;
Softwarekomponenten und ihre Beziehungen bleiben erhalten. Fehlt ein eigener
Dependency-Eintrag der Image-Root, verbindet ihn die Projektion mit allen
inventarisierten Softwarekomponenten einschließlich verschachtelter Komponenten.
Diese strukturellen Kanten bezeichnen Inventarzugehörigkeit, keine direkten
Paketabhängigkeiten oder Laufzeiterreichbarkeit; die Metadata-Property
`studio1:inventory:root-edges` kennzeichnet sie entsprechend. Fehlende
Dependency-Einträge einzelner Pakete bleiben unbekannt und werden nicht ergänzt.

Die Action `.github/actions/project-dtrack-sbom` und der manuelle Workflow
`.github/workflows/backfill-dtrack-sboms.yml` verwenden dieselbe lokale
Projektion. Der Backfill liest nur vorhandene erfolgreiche Full-Records und
SBOMs; er aktualisiert auch bereits vorhandene Varianten und ihre Records,
ohne Full-SBOMs oder deren Records zu ändern. Er startet weder Scans noch
Issue-Aufträge oder Dependency-Track-Uploads.
Er benötigt eine bestätigte manuelle Ausführung auf `main` und veröffentlicht
die Varianten über den geschützten Katalog-Publisher. Für eine rein lokale,
nicht veröffentlichende Berechnung:

```sh
python3 -m scanner.dtrack_backfill \
  --catalog-data ./catalog-data \
  --output ./dtrack-backfill
```

Der Scanner schreibt jeden relevanten Scanstatus zusammen mit seinem Dokument
und dem internen Zustand in einen Git-CAS-Commit; bei `succeeded` enthält
derselbe Commit zusätzlich die SBOM. Parallel konkurrierende Updates werden
nicht überschrieben. Zum Lesen zuerst den Branch auf **eine feste Commit-SHA**
auflösen und Marker, Dokument und bei Erfolg die SBOM ausschließlich aus
diesem Commit laden. Der Consumer muss Marker, Dokumentgröße, UTF-8, JSON ohne
doppelte Felder, exakte Feldmengen/-typen, Identität, Status, Pfad, SBOM-Größe
von höchstens 32 MiB und SBOM-SHA-256 prüfen sowie CycloneDX 1.7 und dessen
Image-/Plattformfelder validieren. Ein nach vollständiger Prüfung des
Commit-Baums nachweislich fehlendes Dokument bedeutet nur „kein
veröffentlichter Datensatz“, nicht „nie angefordert“ oder „fehlgeschlagen“.
Nicht erreichbarer Branch/Commit, fehlender oder ungültiger Marker,
unvollständiger Baum, nicht reguläre Dateien, ungültiges Dokument oder eine
bei `succeeded` fehlende bzw. abweichende SBOM bedeuten **unbekannt/inkonsistent**
und dürfen nicht als Erfolg gelten. Eine isolierte HTTP-404-Antwort beweist
keine Abwesenheit, wenn zugleich Ref oder Zugriffsrechte unklar sind.

Status, Hash und derselbe Commit belegen nur Konsistenz, keine unabhängige
Publisher- oder Scanherkunft. Für eine Vertrauensentscheidung sind die
administrativen Modell-A-Voraussetzungen einschließlich Schutz, App-Identität,
Bypässen und fortlaufender Überwachung separat zu prüfen; API-Prüfung und
Push sind nicht atomar. Der Vertrag ist noch nicht produktiv ausgerollt.

Der Issue-Workflow trennt Scan, Bundleprüfung und Publisher in eigene Jobs.
Der lesende Prüfjob validiert Schema und Manifest-/Plattformbezug und liefert
die Rohdatei als Artefakt. Der Publisher bindet dessen ID, Größe und Digest
über direkte Job-Outputs und GitHub-Metadaten an denselben Run und den
persistierten Claim. Er hasht und speichert ausschließlich Rohbytes, ohne
das fremde ZIP oder SBOM-JSON zu parsen. Er akzeptiert nur Attempt 1;
Recovery und manueller Neustart erzeugen neue Runs. Die Herkunftsbindung
beruht auf dem geschützten Workflow und den direkten `needs`-Outputs, nicht
auf einer kryptographischen Job-Attestierung.
`scanner.artifact` enthält einzelne Prüfungen für Run-, Producer-Job- und
Artefaktmetadaten sowie den Archiv-Digest, holt jedoch keine GitHub-Daten und
authentifiziert weder die Herkunft der API-Antworten noch den vertrauenswürdigen
Commit oder die Zuordnung einer Artefakt-ID zum Producer-Job. Die Jobprüfung
verlangt insbesondere denselben Run und Commit sowie einen erfolgreichen
Attempt 1. Eine Artefakt-ID oder ein
Digest allein beweist nicht die korrekte Erzeugung der SBOM. Der Scanprozess
und seine Abhängigkeiten bleiben Teil
der Vertrauensbasis. Optional überprüfte
[Artifact Attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
können die Herkunft zusätzlich belegen, beweisen aber keine inhaltliche
Korrektheit.
[GitHubs Job-API](https://docs.github.com/en/rest/actions/workflow-jobs)
enthält Run-ID, Attempt, Commit, Namen und Abschlussstatus; die
[Artefakt-API](https://docs.github.com/en/rest/actions/artifacts) weist das
Artefakt einem Run, aber keinem Producer-Job-Attempt zu. Die fehlende Bindung
muss daher aus einem vertrauenswürdigen Workflow-Kontext kommen; eine
nachträgliche Auswahl nur anhand des Artefaktnamens genügt nicht. Die
Jobauswahl verlangt eine vollständige, widerspruchsfreie Seitensammlung
und einen eindeutigen Namen; der vertrauenswürdige Workflow muss dessen
Eindeutigkeit garantieren.
`scanner.provenance` verbindet diese Prüfungen mit einem injizierten
API-Client und verlangt einen unabhängig vertrauenswürdigen Job-Output.
Ohne diesen Kontext wird abgewiesen; die unabhängige Autorisierung des
Workflow-Commits ist eine administrative Vertrauensannahme. Insbesondere sind frei übergebene
Artefakt-IDs oder selbst behauptete Attestierungen kein Herkunftsnachweis.

`scanner.bundle` prüft im lesenden Prüfjob ein
größenbegrenztes ZIP mit genau `syft.json` und `bom.cdx.json`: Archiv-Digest,
JSON, Manifest-/Config-Digests, Image- und Plattformidentität sowie
CycloneDX-Schema. Es führt keinen Bundle-Inhalt aus und veröffentlicht nichts.
Syft-JSON wird auf Identität und eingebettete OCI-Daten geprüft, nicht auf
ein vollständiges Syft-Schema.
Das ZIP und sein erwarteter Digest müssen zuvor aus dem authentifizierten
Scan-Job gebunden sein; die Inhaltsprüfung ersetzt diesen Herkunftsnachweis
nicht. Validierung fremder Daten und etwaige Parser müssen vor der Vergabe von
Publisher-Schreibrechten isoliert werden.

Der separate `scanner.isolated_publisher` verbindet die Prüfungen mit dem
atomaren Daten-Commit; `scanner.publisher` bleibt dagegen gesperrt.
Ein gespeicherter Scan-Claim kann an eine GitHub-Run-ID gebunden werden; diese
ID darf für denselben Scan nach Recovery oder Neustart nicht wiederverwendet
werden. Run-, Job-, Artefakt- und Freigabe-Referenzen werden zusammen mit dem
SBOM-Erfolg gespeichert. Sie sind keine eigenständig verifizierbare Signatur.
Die Run-ID beim Claim stammt aus dem Workflow-Kontext, nicht aus Auftrag oder
Artefakt. Der neue Pfad verlangt die unten beschriebenen Environment- und
Branch-Prüfungen; administrative Schutzannahmen und die Isolation auf GitHub
sind noch nicht unabhängig oder produktiv nachgewiesen. Die Regelprüfung und
der anschließende CAS sind keine gemeinsame Transaktion; ein zwischenzeitlicher
Widerruf bleibt ein Restrisiko.

Für die Isolation verwendet der Workflow einen Prüf-Job ohne Publisher-Key auf
einem frischen GitHub-gehosteten Runner. Prüf- und Schreibjob dürfen
keinen langlebigen Runner, Workspace oder veränderbaren Cache teilen; ein
Runner-Label allein beweist diese Isolation nicht. Erst danach darf ein
anderer, vertrauenswürdiger Job die geprüften SBOM-Bytes zusammen mit einer an
Run, Claim und Artefakt gebundenen Prüfaussage empfangen und mit Schreibrechten
ablegen; dieser Job darf das fremde ZIP oder SBOM-JSON nicht erneut parsen.
GitHub begrenzt
[Job-Outputs](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idoutputs)
auf 1 MB pro Job, approximiert nach UTF-16; möglicherweise als Secrets
erkannte Outputs werden ausgelassen und müssen zum Fehler führen.

Ein lokaler Scan von
`docker.io/opensearchproject/opensearch@sha256:acc1f30665727eb5d186fd15f40079615e1c9a0ee9fd3db3a8180f41d9982f51`
für `linux/amd64` mit Syft 1.57.2 ergab am 10. Dezember 2026 eine mit
CycloneDX CLI 0.33.1 validierte 1.7-SBOM mit 4.428.368 Bytes und 8.620
Komponenten. Der echte Bundle-Inhalt durchlief lokal Validierung und
Dateiübergabe. Am 10. Dezember 2026 speicherte ein Live-Test gegen GitHub die
SBOM und den Status gemeinsam per `createCommitOnBranch` auf einem temporären
Branch und las beide unverändert zurück. Ein veralteter erwarteter Head wurde
abgewiesen. Ein weiterer Test verwendete `GitStore` und `GitHubGitClient`
mit einem Test-Adapter, der ausschließlich den Daten-Ref auf einen temporären
Branch umleitete; Initialisierung, Claim, atomarer SBOM-/Status-Commit,
Readback und die Ablehnung einer Wiederholung gelangen. Das ist kein Test des
neuen Issue-Workflows oder seines Publishers.

Der Workflow verwendet für den Rohdatei-Transport
[`upload-artifact` ab v7 und `archive: false`](https://github.com/actions/upload-artifact/tree/cf430e030ddbb5b0abf93d22962f4752f3646cd9)
und für den Abruf
[`download-artifact` v8](https://github.com/actions/download-artifact/tree/9000827ccba6bdab643e8b6fd33ac0654aef8333)
mit `skip-decompress: true`. Der Upload des ursprünglichen ZIP-Bundles
verwendet weiterhin v4. Die öffentliche
[REST-Download-API](https://docs.github.com/en/rest/actions/artifacts#download-an-artifact)
dokumentiert weiterhin nur das Format `zip`. Ein eigens dafür gestarteter
[GitHub-Actions-Testlauf](https://github.com/studio1gmbh/image-sbom-catalog/actions/runs/48569048508)
übertrug die 4.428.368-Byte-SBOM erfolgreich zwischen zwei Jobs anhand der
Artefakt-ID; Rohdatei-Digest, Länge und API-Metadaten stimmten überein. Das
Testartefakt läuft nach einem Tag ab. Dieser Test prüfte die Actions, nicht den
gesamten Issue-Workflow oder eine Publisher-Berechtigung.

Der Issue-Workflow übernimmt Artefakt-ID, SBOM-Digest und -Größe direkt aus
den Outputs des erfolgreichen Prüfjobs desselben ersten Runs. Zusätzlich sind
authentische Run-/Claim-/Commit-Bindung, unabhängige Commit-Freigabe und
geschützte Runner und Refs erforderlich; Artefakt-ID und Digest allein
beweisen weder Producer-Job noch Scanherkunft. Der Publisher-Job lädt die
Rohdatei ohne Entpacken, erhält danach das App-Token und prüft vor dem
Schreiben Größe und Digest. Die Isolation ist kein Live-Sicherheitsnachweis.
Ein verlorenes oder abgelaufenes Artefakt führt zu einem sichtbaren Fehler und
einem neuen Versuch nach den Recovery-Regeln.

Weitere bestehende Grenzen sind unabhängig vom Transport: Der Bundle-Helfer
begrenzt das ZIP auf 161 MiB, das Syft-JSON auf 128 MiB und die SBOM auf
32 MiB. Die ZIP-Grenze lässt für beide maximal großen Dokumente auch bei
unwirksamer Kompression Platz. Dieselbe SBOM-Grenze gilt bei Erzeugung,
Validierung, Rohdatei-Übergabe und Speicherung; größere SBOMs scheitern
ausdrücklich. Dies sind lokale Ressourcengrenzen, keine GitHub-Grenzen. GitHub
blockiert reguläre Git-Dateien über
[100 MiB](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github);
die maximal nutzbare Größe der GraphQL-Mutation ist nicht ermittelt. Eine
Anfrage mit einer SBOM von genau 32 MiB erhielt im Live-Test HTTP 504; ihr
Ausgang war unbekannt. Die 32-MiB-Grenze darf deshalb nicht allein mit dem
GraphQL-Adapter zugesichert werden.

Der alternative, ausdrücklich zu wählende `GitHubGitPushClient` erstellt den
Commit aus dem erwarteten Parent in einem isolierten Bare-Repository und
überträgt ihn mit einem expliziten Git-Lease für diesen Ref. Der Push
veröffentlicht SBOM und Status in einem Commit; Dateien des Daten-Branches
werden nicht ausgecheckt oder ausgeführt. Git und seine HTTPS-Helfer müssen
über vertrauenswürdige absolute Pfade bereitgestellt werden. Nach jedem
Push-Fehler ist der Ausgang unbekannt und vor jeder Wiederholung durch erneutes
Lesen abzugleichen. Git-Commits sind anders als GitHub-API-Commits nicht
automatisch von GitHub signiert; Schutzregeln und das konkrete App-Token
müssen den Push ausdrücklich erlauben. Die Klasse aktiviert keinen Publisher.

Ein [GitHub-Actions-Livetest](https://github.com/studio1gmbh/image-sbom-catalog/actions/runs/48571737466)
übertrug eine synthetisch erweiterte, CycloneDX-1.7-validierte OpenSearch-SBOM
mit genau 33.554.432 Bytes als Rohartefakt zwischen Jobs; Länge, Hash und
API-Metadaten stimmten. Derselbe Dateiinhalt wurde über das Git-Push-Backend
auf einem Test-Branch atomar mit Status gespeichert und bytegleich
zurückgelesen. Ein konkurrierender Commit zwischen Fetch und Push wurde
beim Live-Test nicht überschrieben. Lokal bestand zusätzlich ein
unkomprimiertes Bundle von 167.772.376 Bytes aus einer künstlich aufgefüllten
128-MiB-Syft-Datei und der 32-MiB-SBOM die Validierung. Die
GitHub-Test-Branches wurden gelöscht;
das Testartefakt läuft nach einem Tag ab. Ein vollständiger produktiver
Issue-/Recovery-/Publisher-Lauf und eine administrative Schutzprüfung wurden
nicht durchgeführt.

Der dauerhafte Status führt Scan- und Index-Zusatzaufgaben getrennt.
Änderungen an Status und Ergebnissen benötigen atomare,
konflikterkennende Updates; ein Erfolg darf erst nach bestätigter dauerhafter
Veröffentlichung erscheinen. Wiederaufnahme benötigt persistierte Versuche
und Fälligkeiten sowie eine überwachte Wiederabstimmung offener Issues.
Die schreibenden Jobs `dispatch`, `publish`, `commit-index`, `record-failure`
und `reserve-issue` teilen eine GitHub-Actions-Concurrency-Gruppe mit
`queue: max`. So werden Intake, Claims, Veröffentlichung, Fehlerstatus und
Abschluss-Intents nacheinander geschrieben; die Scan- und
Validierungsjobs bleiben außerhalb der Gruppe und können parallel laufen.
Der authentifizierte `issues.opened`-Snapshot wird im `dispatch`-Job
persistiert, bevor dessen abhängige Scan-Jobs starten. Unklare
Katalog-Git-Mutationsergebnisse werden nach frischem Readback und exakter
Zustands-/Fence-Prüfung höchstens zehnmal erneut versucht; Erfolg wird erst
nach bestätigtem Readback gemeldet. Externe GitHub-Issue-Kommentar-POSTs
werden dagegen nie blind wiederholt: Ein passender Bot-Kommentar wird
abgeglichen, andernfalls bleibt die manuelle Wiederabstimmung erforderlich.

Das ist keine Garantie für verlustfreie Annahme: `queue: max` hält höchstens
100 wartende Jobs; weitere Jobs werden abgebrochen, und ein Ereignis kann
bereits vor dem dauerhaften Intake ausfallen. Für eine verbindliche Annahme
braucht es einen externen dauerhaften Webhook-Eingang: Original-Payload und
Delivery-ID authentifizieren, vor der erfolgreichen Webhook-Bestätigung
dauerhaft in Queue/Outbox speichern und anschließend idempotent in den
Katalogzustand übernehmen. GitHub-Concurrency allein ist keine dauerhafte
Warteschlange.
Eine Recovery darf nicht ungeprüft den aktuellen Body eines zwischenzeitlich
editierten Issues als ursprünglichen Bot-Auftrag übernehmen: Der validierte
Ereignis-Snapshot muss dauerhaft und konfliktfrei gebunden werden; für
verlorene Eröffnungsereignisse ist der vertrauenswürdige Wiederherstellungsweg
ein neuer, von der Auftraggeber-App erneut validierter Issue-Auftrag. Der
aktuelle Body des alten Issues darf dafür nicht als Original dienen.
`scanner.recovery` kann einen authentifizierten aktuellen Issue gegen einen
bereits vorhandenen, unabhängig vertrauenswürdigen Snapshot und die aktuelle
Allowlist prüfen; ohne Snapshot liefert es `MissingOpeningSnapshot`, ohne den
aktuellen Body zu verwenden. Ein fehlender Snapshot allein beweist noch keinen
Ereignisverlust: Das Ereignis kann noch verarbeitet werden. Erneute Erstellung
und Deduplizierung benötigen deshalb eine zuverlässige Abstimmung mit dem
dauerhaften Zustand. Der Helfer ruft keine GitHub-API auf, erstellt kein Issue
und startet keine Wiederaufnahme.

Der GraphQL-Speicheradapter verwendet eine einzige Mutation
[`createCommitOnBranch`](https://docs.github.com/en/graphql/reference/commits#createcommitonbranch)
mit `expectedHeadOid` und gemeinsamen Dateiänderungen. Der separate
Git-Push-Adapter verwendet stattdessen einen erwarteten alten Ref und einen
gemeinsamen Commit. Ein `force: false` bei einem REST-Ref-Update ist kein
Ersatz für diesen erwarteten alten Stand.
Konflikte erfordern erneutes Lesen und Planen; nach einem Timeout ist der
Ausgang unbekannt und muss vor einer Wiederholung geklärt werden. Ein
rollen- und regelsicher vor Rücksetzung geschützter Daten-Ref ist zusätzlich
nötig: Ein identischer Head nach einer zwischenzeitlichen Rücksetzung (ABA)
ist mit wertbasiertem CAS nicht erkennbar.

Die atomare Speicherroutine validiert weder Scanherkunft noch SBOM-Inhalt;
`commit_scan_unchecked` ist ausdrücklich **kein sicherer Publisher**. Sie
setzt für das Fencing auf denselben erwarteten Daten-Head wie die Recovery:
Eine abgelaufene Lease berechtigt zur Recovery, widerruft den Claim aber nicht
allein durch Zeitablauf. Der erfolgreiche CAS für Recovery oder atomare
SBOM-/Statusveröffentlichung gewinnt; danach schlägt der andere fehl und muss
neu planen. So kann auch ein verspäteter Scan vor einer Recovery noch gewinnen,
aber nach einer bereits gespeicherten Recovery nicht mehr veröffentlichen.
Alle Writer müssen dieses Protokoll einhalten und Claim-IDs eindeutig
vergeben; Rücksetzungen des Daten-Refs bleiben ausgeschlossen. Eine
zuverlässige Uhr ist weiterhin für sinnvolle Wiederholungsfristen und
Recovery-Verfügbarkeit notwendig, aber nicht für das Fencing konkurrierender
Commits. Vor Aktivierung braucht es authentifizierte API- und Workflow-Kontexte,
Bundle-Prüfung, sichere Verwaltung der Schreibrechte und Tests gegen GitHub.
Kein Erfolg darf aus den lokalen Fake-API-Tests abgeleitet werden.

## Lizenz

Dieses Projekt steht unter der MIT-Lizenz. Siehe [LICENSE](LICENSE).
