# Image SBOM Catalog

Ein öffentlicher, wiederverwendbarer Katalog von CycloneDX-Software-Stücklisten (SBOMs) für öffentliche Container-Images.

## Ziel

Der Katalog soll Image-SBOMs eindeutig einem Image zuordnen: über Registry, Repository, den Digest des plattformspezifischen Manifests und die Plattform. So können Projekte vorhandene SBOMs wiederverwenden, statt sie für dasselbe Image erneut zu erzeugen.

Ein öffentlicher Scanner soll künftig Aufträge entgegennehmen und fehlende SBOMs erstellen. Bei Multi-Arch-Images ist zusätzlich eine SBOM für ARM64 vorgesehen, sofern diese Plattform verfügbar ist.

Die SBOMs sollen auch in privaten Kundenprojekten genutzt werden können, um daraus SBOMs für private Deployments zusammenzustellen. Kundenspezifische Deployment-SBOMs und Secrets gehören nicht in dieses öffentliche Repository.

## Status

Der Katalog und der beschriebene Scanner-Ablauf sind geplant; Scanner und Automatisierung sind noch nicht implementiert.

## Lizenz

Dieses Projekt steht unter der MIT-Lizenz. Siehe [LICENSE](LICENSE).
