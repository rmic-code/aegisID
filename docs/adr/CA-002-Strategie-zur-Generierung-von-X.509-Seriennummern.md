## CA-002: Strategie zur Generierung von X.509-Seriennummern

### Richtlinien

- RFC 5280
- BSI TR-02102-1

### Status

Entschieden

### Entscheidung (zusammengefasst)

Die Zertifikatsseriennummern werden als positive Ganzzahlen aus einem Zeitstempel, einer Node-ID, einem monotonen Zähler und einem kryptographisch sicheren Zufallswert erzeugt.

Aufbau der Seriennummer:

```text
+----------------+--------------+--------------+----------------+
| Timestamp 48   | NodeID 16    | Counter 16   | Random 48      |
+----------------+--------------+--------------+----------------+
```

Alle numerischen Komponenten werden im Big-Endian-Format kodiert.

Die Zufallskomponente wird durch einen kryptographisch sicheren Zufallszahlengenerator (`crypto/rand`) erzeugt und dient der Erhöhung der Unvorhersagbarkeit der Seriennummern.

---

### Technische Eigenschaften

- 48-Bit Unix-Timestamp in Millisekunden
- Zeitbereich der Zeitkomponente von 1970 bis ca. Jahr 10889
- 16-Bit Node-ID zur Identifikation verteilter Ausstellungsinstanzen
- 16-Bit Counter für bis zu 65.536 Zertifikatsausstellungen pro Millisekunde und Node
- 48-Bit kryptographischer Zufallsanteil zur Erhöhung der Entropie
- Gesamtlänge: 128 Bit

---

### Kontext

Gemäß RFC 5280 müssen Zertifikatsseriennummern innerhalb einer Certification Authority eindeutig sein.

Die Architektur von Aegis soll folgende Anforderungen erfüllen:

- Eindeutige Zertifikatsseriennummern innerhalb der Certification Authority
- Verteilte Ausstellung von Zertifikaten
- Keine zentrale Datenbank
- Keine globale Synchronisation
- Zeitliche Nachvollziehbarkeit
- Horizontale Skalierbarkeit
- Hohe Entropie und Unvorhersagbarkeit
- Zukunftssichere Architektur für verteilte CA-Dienste

---

### Betrachtete Alternativen

#### Fortlaufender Zähler

**Vorteile**

- Garantierte Eindeutigkeit
- Einfache Implementierung

**Nachteile**

- Zentrale Koordination erforderlich
- Schlechte horizontale Skalierbarkeit
- Keine Entropie
- Vollständig vorhersagbare Seriennummern

#### Reiner Zufallswert

**Vorteile**

- Einfache Implementierung
- Keine zentrale Koordination erforderlich
- Hohe Entropie

**Nachteile**

- Keine zeitliche Sortierbarkeit
- Keine nachvollziehbare Herkunft
- Keine garantierte Eindeutigkeit

#### UUIDv7

**Vorteile**

- Verteilte Generierung
- Zeitlich sortierbar
- Hohe Kollisionssicherheit
- Bewährtes und standardisiertes Format

**Nachteile**

- Keine garantierte Eindeutigkeit
- Zusätzliche UUID-Semantik
- Für X.509-Zertifikate nicht erforderlich

---

### Entscheidung

Die Seriennummer setzt sich aus folgenden Bestandteilen zusammen:

- Zeitstempel zur zeitlichen Ordnung
- Node-ID zur Identifikation verteilter Ausstellungsinstanzen
- Monotonem Zähler zur Sicherstellung der Eindeutigkeit
- Kryptographisch sicherem Zufallswert zur Erhöhung der Entropie und Unvorhersagbarkeit

Jede CA-Instanz erhält eine eindeutige Node-ID.

Innerhalb einer Instanz wird ein lokaler monotoner Zähler geführt. Dadurch können bis zu 65.536 Zertifikate innerhalb derselben Millisekunde eindeutig erzeugt werden.

Der Zähler wird beim Wechsel der Millisekunde zurückgesetzt.

Die Kombination aus Zeitstempel, Node-ID, Zähler und Zufallswert ermöglicht die verteilte Generierung von Zertifikatsseriennummern ohne zentrale Koordination.

---

### Begründung

Die gewählte Struktur verbindet die Vorteile mehrerer Ansätze.

Der Zeitanteil ermöglicht eine natürliche zeitliche Sortierung von Zertifikaten sowie eine vereinfachte Analyse von Audit-Logs.

Die Node-ID trennt mehrere Ausstellungsinstanzen logisch voneinander und reduziert das Risiko instanzübergreifender Kollisionen.

Der monotone Zähler stellt sicher, dass innerhalb derselben Instanz auch bei mehreren Zertifikatsausstellungen innerhalb derselben Millisekunde keine identischen Seriennummern erzeugt werden.

Der kryptographisch sichere Zufallsanteil dient nicht der Eindeutigkeit, sondern der Erhöhung der Unvorhersagbarkeit der Seriennummern. Dadurch werden Rückschlüsse auf Ausstellungsraten, zukünftige Zertifikatsausstellungen und interne Strukturen erschwert.

Im Gegensatz zu einem globalen Sequenzgenerator wird keine zentrale Infrastruktur zur Vergabe von Seriennummern benötigt.

Die gewählte Struktur bleibt horizontal skalierbar und unterstützt zukünftige verteilte Ausstellungsdienste.

---

### Konsequenzen

- Zertifikatsseriennummern sind zeitlich sortierbar.
- Mehrere CA-Instanzen können parallel Zertifikate ausstellen.
- Es wird keine zentrale Seriennummerndatenbank benötigt.
- Jede CA-Instanz benötigt eine eindeutig konfigurierte Node-ID.
- Jede CA-Instanz führt einen lokalen monotonen Zähler.
- Die Generierung erfolgt vollständig lokal.
- Die Seriennummern enthalten keine personenbezogenen Informationen.
- Die Architektur unterstützt horizontale Skalierung und verteilte Ausstellungsszenarien.
- Pro Node können bis zu 65.536 eindeutige Zertifikatsseriennummern pro Millisekunde erzeugt werden.
- Die Zeitkomponente ist bis etwa zum Jahr 10889 ausreichend.

../README.md

[← Zurück zum Inhaltsverzeichnis](../README.md)