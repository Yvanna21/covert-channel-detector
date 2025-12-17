/*
===============================================================
MOTEUR CENTRAL DE DÉTECTION
===============================================================

Objectif :
Orchestrer l'exécution des règles de détection sur chaque paquet
et accumuler les alertes structurées pour reporting.

Améliorations :
- Utilise la classe Alert pour un stockage structuré
- Capture le numéro de paquet pour référence
- Gestion centralisée des alertes
*/

package com.covertdetector.detector;

import com.covertdetector.detector.rules.*;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.TcpPacket;
import java.util.ArrayList;
import java.util.List;
import java.util.Collections;

public class CovertChannelDetector {
    private final List<Alert> alerts = new ArrayList<>();
    private int currentPacketNumber = 0;
    
    public void analyzePacket(Packet packet, long timestamp) {
        currentPacketNumber++;
        
        if (!packet.contains(IpV4Packet.class)) {
            return;
        }
        
        IpV4Packet ip = packet.get(IpV4Packet.class);
        String srcAddr = ip.getHeader().getSrcAddr().getHostAddress();
        String dstAddr = ip.getHeader().getDstAddr().getHostAddress();
        String basicFlow = srcAddr + " → " + dstAddr;
        
        // Appeler les règles avec la nouvelle signature
        RuleR1_IPIDEntropy.check(ip, alerts, timestamp, currentPacketNumber, basicFlow);
        RuleR2_ReservedIPBits.check(ip, alerts, currentPacketNumber, basicFlow);
        
        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcp = packet.get(TcpPacket.class);
            var header = tcp.getHeader();
            
            String tcpFlow = String.format("%s:%d → %s:%d",
                srcAddr, header.getSrcPort().valueAsInt(),
                dstAddr, header.getDstPort().valueAsInt());
            
            RuleR4_TCPRebound.check(packet, alerts, timestamp, currentPacketNumber, tcpFlow);
            RuleR5_ReservedTCPBits.check(header, alerts, currentPacketNumber, tcpFlow);
        }
    }
    
    public List<Alert> getAlerts() {
        List<Alert> sortedAlerts = new ArrayList<>(alerts);
        Collections.sort(sortedAlerts);
        return sortedAlerts;
    }
    
    public void clearAlerts() {
        alerts.clear();
        currentPacketNumber = 0;
    }
    
    public int getAlertCount() {
        return alerts.size();
    }
    
    public int getCurrentPacketNumber() {
        return currentPacketNumber;
    }
}