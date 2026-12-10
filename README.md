# Image SBOM Catalog

Ein öffentlicher, wiederverwendbarer Katalog von CycloneDX-Software-Stücklisten (SBOMs) für öffentliche Container-Images.

## Ziel

Der Katalog soll Image-SBOMs eindeutig einem Image zuordnen: über Registry, Repository, den Digest des plattformspezifischen Manifests und die Plattform. So können Projekte vorhandene SBOMs wiederverwenden, statt sie für dasselbe Image erneut zu erzeugen.

Ein öffentlicher Scanner soll künftig Aufträge entgegennehmen und fehlende SBOMs erstellen. Bei Multi-Arch-Images ist zusätzlich eine SBOM für ARM64 vorgesehen, sofern diese Plattform verfügbar ist.

Die SBOMs sollen auch in privaten Kundenprojekten genutzt werden können, um daraus SBOMs für private Deployments zusammenzustellen. Kundenspezifische Deployment-SBOMs und Secrets gehören nicht in dieses öffentliche Repository.

## Status

Der Katalog und der beschriebene Scanner-Ablauf sind geplant; Scanner und Automatisierung sind noch nicht implementiert.

## Vorgeschlagene Repository-Struktur

Die folgende Struktur ist ein Vorschlag und noch nicht angelegt. Pfade und Dateinamen sind beispielhaft; der Vorschlag legt keine Pipeline oder konkreten Formate fest.

```text
.github/
  workflows/
    scan-images.yml             # geplanter öffentlicher Scan-Workflow
config/
  image-allowlist.yaml          # Vorschlag: freigegebene öffentliche Images
jobs/
  <request-id>.yaml             # Vorschlag: einzelne Scanaufträge
sboms/
  <registry>/<image>/
    <manifest-digest>/
      <platform>.cdx.json       # CycloneDX-SBOM je Plattform-Manifest
```

Ein SBOM-Eintrag soll über Registry, Image/Repository, plattformspezifischen Manifest-Digest und Plattform identifizierbar sein. Noch offen sind unter anderem Auftragsformat und -auslösung, Pflege und Prüfung der Allowlist, die Abbildung von Registry- und Image-Namen auf Pfade sowie Indexierung und Versionierung des Katalogs.

## Lizenz

Dieses Projekt steht unter der MIT-Lizenz. Siehe [LICENSE](LICENSE).
