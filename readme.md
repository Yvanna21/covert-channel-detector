                Détecteur de Canaux Cachés IP/TCP
                
📋 Description du Projet
Outil de détection de canaux cachés exploitant les protocoles IP/TCP. Développé en Java avec une architecture modulaire, il permet d'identifier des communications dissimulées dans les en-têtes réseau.

🎯 Objectifs Pédagogiques
Implémenter des algorithmes de détection d'anomalies
Analyser des captures réseau (PCAP) en temps réel
Générer des rapports d'analyse professionnels

📁 Structure du Projet
text
covert-detector/
├── src/main/java/com/covertdetector/
│   ├── Main.java                    # Point d'entrée principal
│   ├── detector/
│   │   ├── Alert.java               # Structure des alertes
│   │   ├── CovertChannelDetector.java # Moteur de détection
│   │   └── rules/                   # Règles de détection
│   │       ├── RuleR1_IPIDEntropy.java      # Règle 1
│   │       ├── RuleR2_ReservedIPBits.java   # Règle 2
│   │       ├── RuleR4_TCPRebound.java       # Règle 4
│   │       └── RuleR5_ReservedTCPBits.java  # Règle 5
│   ├── pcap/
│   │   └── PcapReader.java          # Lecteur de fichiers PCAP
│   └── report/
│       └── ReportGenerator.java     # Générateur de rapports
├── pom.xml                          # Configuration Maven
└── README.md                        # fichier de description

🔧 Installation et Configuration
Prérequis
Java JDK 17+ : Télécharger
Maven 3.8+ : Télécharger
libpcap (Linux/Mac) ou WinPcap/Npcap (Windows)

Installation des dépendances
bash
# Sur Ubuntu/Debian
sudo apt-get install libpcap-dev

# Sur macOS avec Homebrew
brew install libpcap

# Sur Windows
# Téléchargez Npcap : https://npcap.com/#download
Compilation du projet
bash


# Compilez avec Maven
mvn clean compile

# Compiler et exécuter directement
mvn compile exec:java -Dexec.args="capture.pcap -v"

# Exécuter avec des paramètres spécifiques
mvn exec:java -Dexec.mainClass="com.covertdetector.Main" -Dexec.args="capture.pcap -v -o rapport.json"

Téléchargement de fichiers de test
# Trafic malveillant (exercices)
# Visitez : https://www.malware-traffic-analysis.net/

📈 Interprétation des Résultats
Niveaux de gravité
🔴 CRITIQUE : Rebond TCP (R4) - Activité suspecte active
🟠 ÉLEVÉE : Violation RFC (R2, R5) - Anomalie protocolaire
🟡 MOYENNE : Entropie faible (R1) - Possible encodage
🟢 FAIBLE : Aucune menace détectée