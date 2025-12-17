package com.covertdetector;

import com.covertdetector.detector.CovertChannelDetector;
import com.covertdetector.pcap.PcapReader;
import com.covertdetector.report.ReportGenerator;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;
import java.sql.Timestamp;

public class Main {
    public static void main(String[] args) {
        System.out.println("=".repeat(60));
        System.out.println("🔍 DÉTECTEUR DE CANAUX CACHÉS IP/TCP - v1.2");
        System.out.println("=".repeat(60));
        
        if (args.length == 0) {
            showHelp();
            return;
        }
        
        String pcapFile = args[0];
        boolean verbose = false;
        String outputFile = null;
        
        for (int i = 1; i < args.length; i++) {
            if (args[i].equals("-v") || args[i].equals("--verbose")) {
                verbose = true;
            } else if (args[i].equals("-o") || args[i].equals("--output")) {
                if (i + 1 < args.length) {
                    outputFile = args[++i];
                }
            } else if (args[i].equals("-h") || args[i].equals("--help")) {
                showHelp();
                return;
            }
        }
        
        try {
            if (verbose) {
                System.out.println("\n📋 MODE VERBOSE ACTIVÉ");
                System.out.println("─".repeat(40));
                PcapReader.lireEtAfficher10PremiersPaquets(pcapFile);
            }
            
            System.out.println("\n🔬 ANALYSE COMPLÈTE EN COURS...");
            
            CovertChannelDetector detector = new CovertChannelDetector();
            int totalPackets = 0;
            
            try (PcapHandle handle = Pcaps.openOffline(pcapFile)) {
                Packet packet;
                while ((packet = handle.getNextPacket()) != null) {
                    totalPackets++;
                    
                    Timestamp timestampObj = handle.getTimestamp();
                    long timestamp = timestampObj.getTime();
                    
                    detector.analyzePacket(packet, timestamp);
                    
                    if (verbose && totalPackets % 1000 == 0) {
                        System.out.printf("   ⏳ %d paquets analysés...\n", totalPackets);
                    }
                }
            }
            
            System.out.printf("\n✅ Analyse terminée : %d paquets traités\n", totalPackets);
            
            // CORRECTION : Utiliser getAlerts() qui retourne List<Alert>
            ReportGenerator.displayConsoleReport(
                detector.getAlerts(),  // List<Alert>
                pcapFile, 
                totalPackets
            );
            
            if (outputFile != null) {
                ReportGenerator.exportToJSON(
                    detector.getAlerts(),  // List<Alert>
                    pcapFile,
                    totalPackets,
                    outputFile
                );
            }
            
        } catch (Exception e) {
            System.err.println("\n❌ ERREUR : " + e.getMessage());
            if (verbose) {
                e.printStackTrace();
            }
        }
    }
    
    private static void showHelp() {
        System.out.println("\n📖 UTILISATION :");
        System.out.println("  java -jar covert-detector.jar <fichier.pcap> [options]\n");
        System.out.println("🛠️  OPTIONS :");
        System.out.println("  -v, --verbose    Affiche les 10 premiers paquets + progression");
        System.out.println("  -o <fichier>     Exporte le rapport au format JSON");
        System.out.println("  -h, --help       Affiche cette aide\n");
        System.out.println("📝 EXEMPLES :");
        System.out.println("  java -jar covert-detector.jar capture.pcap");
        System.out.println("  java -jar covert-detector.jar capture.pcap -v -o rapport.json");
        System.out.println("  mvn exec:java -Dexec.mainClass=\"com.covertdetector.Main\" -Dexec.args=\"capture.pcap -v\"");
    }
}