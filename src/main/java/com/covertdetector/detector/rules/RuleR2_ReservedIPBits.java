/*
===============================================================
RÈGLE R2 – DÉTECTION DU BIT RÉSERVÉ IP (EVIL BIT)
===============================================================

Objectif :
Détecter l'utilisation illicite du bit réservé dans l'en-tête IPv4,
également appelé "Evil Bit" (RFC 3514 - humoristique mais technique).

Principe technique :
- Le bit réservé (position 0 du champ Flags IPv4) doit toujours être à 0
- Toute valeur à 1 constitue une violation explicite des RFC
- Détection simple mais normative, sans ambiguïté

Méthode :
- Test direct du champ ReservedFlag via Pcap4J
- Analyse stateless (paquet par paquet)
- Pas d'heuristique nécessaire

Conformité :
- RFC 791 (IPv4) - bits réservés doivent être à zéro
- RFC 3514 (The "Evil Bit") - proposition humoristique de sécurité
- Cahier des charges R2 : détection bits réservés IP

Outils associés :
- Wireshark filtre : ip.flags.rb == 1
- tshark -r file.pcap -Y "ip.flags.reserved == 1"
- Scapy (génération de tests) : IP(flags='Reserved')
*/

package com.covertdetector.detector.rules;

import org.pcap4j.packet.IpV4Packet;
import com.covertdetector.detector.Alert;
import java.util.List;

public class RuleR2_ReservedIPBits {
    
    // NOUVELLE SIGNATURE : ajout de packetNumber et flow
    public static void check(IpV4Packet ip, List<Alert> alerts, int packetNumber, String flow) {
        boolean reservedFlag = ip.getHeader().getReservedFlag();
        
        if (reservedFlag) {
            String message = "Bit réservé IP activé (Evil Bit) - Violation RFC 791";
            alerts.add(new Alert("R2", message, packetNumber, System.currentTimeMillis(), flow));
        }
    }
}