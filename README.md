# Image SBOM Catalog

Ein öffentlicher, wiederverwendbarer Katalog von CycloneDX-Software-Stücklisten (SBOMs) für öffentliche Container-Images.

## Ziel

Der Katalog soll Image-SBOMs eindeutig einem Image zuordnen: über Registry, Repository, den Digest des plattformspezifischen Manifests und die Plattform. So können Projekte vorhandene SBOMs wiederverwenden, statt sie für dasselbe Image erneut zu erzeugen.

Ein öffentlicher Scanner soll künftig Aufträge entgegennehmen und fehlende SBOMs erstellen. Bei Multi-Arch-Images ist zusätzlich eine SBOM für ARM64 vorgesehen, sofern diese Plattform verfügbar ist.

Die SBOMs sollen auch in privaten Kundenprojekten genutzt werden können, um daraus SBOMs für private Deployments zusammenzustellen. Kundenspezifische Deployment-SBOMs und Secrets gehören nicht in dieses öffentliche Repository.

## Status

Ein lokaler Scanner-Kern kann eine einzelne Image-SBOM erzeugen und prüfen.
Er veröffentlicht noch nichts im Katalog. Die Auftragsverarbeitung und der
öffentliche Scan-Workflow sind noch nicht implementiert; ein lokal erzeugtes
Ergebnis ist **kein** Katalogeintrag und kein erfolgreicher öffentlicher Auftrag.

## Lokaler Scan-Kern

Voraussetzungen sind Python 3.9 oder neuer, [Syft](https://github.com/anchore/syft)
und die [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli). Der Kern
wurde mit Syft 1.57.2 und CycloneDX CLI 0.33.1 geprüft.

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
exakten Namespace. Die Datei ist vertrauenswürdige Konfiguration und darf nicht
durch Auftraggeber geändert werden können.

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
Ihr Output `sbom-path` zeigt ausschließlich auf eine temporäre lokale Datei;
die Action veröffentlicht keinen Katalogeintrag. Fehlgeschlagene Scans werden
nach einer und zwei Minuten erneut versucht; nach drei Fehlschlägen schlägt die
Action sichtbar fehl. Eine abgebrochene Action setzt diese Versuche nicht fort.

## Issue-Aufträge

Ein Issue soll künftig direkt den Scan auslösen; die separate Auftraggeber-App
benötigt dafür kein `contents: write`. Als verbindliche Schnittstelle akzeptiert
`python3 -m scanner.request` auf stdin ausschließlich ein JSON-Objekt mit
`registry`, `repository`, `manifest-digest`, `platform` und optional
`index-digest`. Alle Werte sind Strings. Zusätzliche oder doppelte Felder,
Tags und nicht freigegebene Repositories werden abgewiesen. Das Programm
gibt nur den validierten Auftrag aus. Diese Validierung ist vor der
Veröffentlichung eines Issues erforderlich: Ein öffentliches Issue zeigt
seinen Inhalt bereits vor einer serverseitigen Prüfung. Es darf keine
Kundenidentitäten, PR-Bezüge, Tags oder Secrets enthalten.

Für den späteren Workflow kann `python3 -m scanner.issue` ein
`issues.opened`-Ereignis anhand der konfigurierten numerischen
`SCANNER_REQUESTER_BOT_ID` prüfen. Ohne korrekt konfigurierte Bot-ID oder bei
anderem Sender/Autor wird es abgelehnt. Die Prüfung nach Erstellung ersetzt
nicht die notwendige Prüfung vor dem öffentlichen POST.

Der Index-Kern kann aus einem per Digest fixierten Docker-Hub-Index ein
zusätzliches ARM64-Manifest ermitteln. Er prüft den Index-Digest und die
Zugehörigkeit des angefragten Manifests; mehrere unterschiedliche ARM64-
Kandidaten gelten als mehrdeutig und werden nicht automatisch ausgewählt.
Der Kern startet derzeit selbst keinen Scan und verwaltet keinen Status.

## Noch offen

Ein Issue-Workflow, dauerhafte Veröffentlichung, Deduplizierung,
dauerhafte Wiederholungen nach Laufabbrüchen, Statusverwaltung und automatische zusätzliche ARM64-Scans sind
noch nicht implementiert. Diese Funktionen dürfen nicht aus einem erfolgreichen
lokalen Scan abgeleitet werden. Der Publisher muss getrennt vom Scanlauf
arbeiten und Ergebnisse an den vertrauenswürdigen Scanlauf binden.
Schutz von `main` und der Workflow-/Scanner-Konfiguration sowie der
Publisher-Schreibweg müssen vor einer produktiven Aktivierung eingerichtet
und überprüft werden. Ein zukünftiger Katalogschlüssel muss Registry,
Repository, vollständigen plattformbezogenen Manifest-Digest und Plattform
enthalten.

## Lizenz

Dieses Projekt steht unter der MIT-Lizenz. Siehe [LICENSE](LICENSE).
