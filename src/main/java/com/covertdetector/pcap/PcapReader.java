/*
===============================================================
LECTEUR ET ANALYSEUR PCAP
===============================================================

Objectif :
Fournir une interface de lecture de fichiers PCAP compatible libpcap
avec deux modes d'opération :
1. Mode verbose : affichage des premiers paquets pour vérification
2. Mode analyse : injection des paquets dans le détecteur

Fonctionnalités :
- Lecture via Pcap4J (wrapper Java de libpcap)
- Support des timestamps réels pour analyse temporelle
- Filtrage automatique paquets IP/TCP
- Gestion robuste des erreurs de format

Dépendances :
- libpcap (système) ou WinPcap (Windows)
- Bibliothèque Pcap4J 1.8.2+
- Fichiers .pcap, .pcapng (selon support)
*/

package com.covertdetector.pcap;

import org.pcap4j.core.*;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.Packet;
import com.covertdetector.detector.CovertChannelDetector; 
import java.sql.Timestamp;

public class PcapReader {

    /**
     * Affiche les 10 premiers paquets IP/TCP d'un fichier PCAP
     * Mode pédagogique pour vérification visuelle
     */
    public static void lireEtAfficher10PremiersPaquets(String fichierPcap) {
        try (PcapHandle handle = Pcaps.openOffline(fichierPcap)) {
            System.out.println("📁 Fichier ouvert : " + fichierPcap);
            System.out.println("📊 10 premiers paquets IP/TCP :\n");

            int count = 0;
            Packet packet;
            
            while ((packet = handle.getNextPacket()) != null && count < 10) {
                count++;

                if (packet.contains(IpV4Packet.class) && packet.contains(TcpPacket.class)) {
                    IpV4Packet ip = packet.get(IpV4Packet.class);
                    TcpPacket tcp = packet.get(TcpPacket.class);
                    TcpPacket.TcpHeader tcpHeader = tcp.getHeader();
                    
                    // Construction chaîne flags TCP
                    StringBuilder flags = new StringBuilder();
                    if (tcpHeader.getFin()) flags.append("FIN ");
                    if (tcpHeader.getSyn()) flags.append("SYN ");
                    if (tcpHeader.getRst()) flags.append("RST ");
                    if (tcpHeader.getPsh()) flags.append("PSH ");
                    if (tcpHeader.getAck()) flags.append("ACK ");
                    if (tcpHeader.getUrg()) flags.append("URG ");
                    
                    // Vérification bits réservés TCP (R5)
                    byte[] rawData = tcpHeader.getRawData();
                    if (rawData.length >= 13) {
                        int byte12 = rawData[12] & 0xFF;
                        int reservedBits = (byte12 >> 4) & 0x07;
                        
                        if (reservedBits != 0) {
                            flags.append(String.format("[RES:0x%X] ", reservedBits));
                            System.out.println("   🚨 ALERTE PRÉLIMINAIRE : Bits réservés TCP utilisés !");
                        }
                    }
                    
                    // Affichage formaté
                    System.out.printf(" [%2d] %-15s → %-15s | IP ID: %5d | Seq: %10d | Flags: %s%n",
                            count,
                            ip.getHeader().getSrcAddr().getHostAddress(),
                            ip.getHeader().getDstAddr().getHostAddress(),
                            ip.getHeader().getIdentificationAsInt() & 0xFFFF,
                            tcpHeader.getSequenceNumberAsLong(),
                            flags.toString().trim());
                    
                    // Vérification incohérence URG (R5)
                    if (!tcpHeader.getUrg() && tcpHeader.getUrgentPointerAsInt() != 0) {
                        System.out.printf("   ⚠️  SUSPICION : URG Pointer = %d mais flag URG = 0%n", 
                                tcpHeader.getUrgentPointerAsInt());
                    }
                }
            }
            
            System.out.println("\n✅ Affichage terminé. " + count + " paquets analysés.");
            
        } catch (Exception e) {
            System.err.println("❌ Erreur lors de la lecture PCAP : " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Analyse complète d'un fichier PCAP avec le détecteur
     * Transmet les timestamps réels pour analyse temporelle
     */
  public static void analyzeWithDetector(String fichierPcap, CovertChannelDetector detector) {
    try (PcapHandle handle = Pcaps.openOffline(fichierPcap)) {
        System.out.println("🔍 Analyse complète du fichier : " + fichierPcap);
        
        Packet packet;
        int packetCount = 0;
        
        while ((packet = handle.getNextPacketEx()) != null) {
            packetCount++;
            // CORRECTION : Utiliser java.sql.Timestamp
            Timestamp timestampObj = handle.getTimestamp();
            long timestamp = timestampObj.getTime(); // Conversion en millisecondes
            detector.analyzePacket(packet, timestamp);
            
            if (packetCount % 5000 == 0) {
                System.out.printf("   Processed %d packets...\n", packetCount);
            }
        }
        
        System.out.printf("✅ Analyse terminée : %d paquets traités\n", packetCount);
        
    } catch (Exception e) {
        System.err.println("❌ Erreur lors de l'analyse PCAP : " + e.getMessage());
        e.printStackTrace();
    }
}
}