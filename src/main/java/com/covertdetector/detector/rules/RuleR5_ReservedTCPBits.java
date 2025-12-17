/*
===============================================================
RÈGLE R5 – BITS RÉSERVÉS TCP ET POINTEUR URG
===============================================================

Objectif :
Détecter les canaux cachés exploitant :
1. Les bits réservés de l'en-tête TCP (positions 4-6 de l'octet 12)
2. L'incohérence entre le flag URG et le pointeur d'urgence

Principe technique :
- Bits réservés TCP (RFC 793) : doivent être à zéro
- Pointeur URG : doit être à zéro sauf si flag URG = 1
- Ces champs rarement utilisés sont idéaux pour stockage caché

Méthode :
- Analyse bit-à-bit de l'en-tête TCP brut
- Extraction manuelle des bits réservés (4-6)
- Vérification cohérence URG flag/pointer

Conformité :
- RFC 793 (TCP) - bits réservés pour usage futur
- Standards IETF - URG pointer sémantique
- Cahier des charges R5 : détection bits TCP réservés + URG

Outils associés :
- tshark -r file.pcap -Y "tcp.flags.reserved != 0"
- Wireshark filtre : tcp.flags.reserved
- Scapy : TCP(reserved=1, urgptr=100) / send(IP()/TCP())
*/

package com.covertdetector.detector.rules;

import org.pcap4j.packet.TcpPacket.TcpHeader;
import com.covertdetector.detector.Alert;
import java.util.List;

public class RuleR5_ReservedTCPBits {
    
    // NOUVELLE SIGNATURE : ajout de packetNumber et flow
    public static void check(TcpHeader header, List<Alert> alerts, int packetNumber, String flow) {
        byte[] rawData = header.getRawData();
        
        if (rawData.length >= 13) {
            int byte12 = rawData[12] & 0xFF;
            int reservedBits = (byte12 >> 4) & 0x07;
            
            if (reservedBits != 0) {
                String message = String.format("Bits réservés TCP non nuls: %d (0x%02X)", 
                    reservedBits, reservedBits);
                alerts.add(new Alert("R5", message, packetNumber, System.currentTimeMillis(), flow));
            }
            
            int byte13 = rawData[13] & 0xFF;
            boolean urgFlag = (byte13 & 0x20) != 0;
            int urgentPointer = header.getUrgentPointerAsInt();
            
            if (!urgFlag && urgentPointer != 0) {
                String message = String.format("URG Pointer = %d mais flag URG = 0", urgentPointer);
                alerts.add(new Alert("R5", message, packetNumber, System.currentTimeMillis(), flow));
            }
            
            if (urgFlag && urgentPointer == 0) {
                String message = "Flag URG activé mais pointeur à 0 (anormal)";
                alerts.add(new Alert("R5", message, packetNumber, System.currentTimeMillis(), flow));
            }
        }
    }
}