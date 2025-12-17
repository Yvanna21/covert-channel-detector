/*
===============================================================
RÈGLE R4 – DÉTECTION DE REBOND TCP (TCP BOUNCE CHANNEL)
===============================================================

Objectif :
Détecter les canaux cachés utilisant la technique du "rebond TCP",
où une séquence anormale SYN→SYN/ACK→RST transmet des données via
les numéros de séquence ou d'acquittement.

Principe technique :
- Séquence rapide (typiquement < 300ms) :
  1. SYN (client vers rebondeur)
  2. SYN/ACK (rebondeur vers destination finale)
  3. RST (fermeture forcée)
- L'information est encodée dans les numéros de séquence, ports, ou timing

Méthode :
- Suivi stateful des flux TCP (5-tuple)
- Analyse temporelle avec timestamps réels
- Détection de la séquence complète dans fenêtre temporelle

Conformité :
- Center for Detection of Covert Channels (CDC) - technique documentée
- Rowland, "Covert Channels in TCP/IP" (1997)
- Cahier des charges R4 : détection rebond TCP/ISN

Outils associés :
- tshark -r file.pcap -Y "tcp.flags.syn==1 and tcp.flags.ack==0"
- Zeek/Bro conn.log (analyse de connexions)
- Outils de génération : covert_tcp, hping3
*/

package com.covertdetector.detector.rules;

import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import com.covertdetector.detector.Alert;
import java.util.*;

public class RuleR4_TCPRebound {
    
    private static final long MAX_DELAY_MS = 300;
    
    private static class FlowState {
        List<PacketEvent> events = new ArrayList<>();
        
        static class PacketEvent {
            Packet packet;
            long timestamp;
            String type;
            
            PacketEvent(Packet p, long ts, String t) {
                packet = p; 
                timestamp = ts; 
                type = t;
            }
        }
    }
    
    private static final Map<String, FlowState> flowStates = new HashMap<>();
    private static final long STATE_TIMEOUT_MS = 5000;
    
    // NOUVELLE SIGNATURE : ajout de packetNumber et flow
    public static void check(Packet packet, List<Alert> alerts, long timestamp, int packetNumber, String flow) {
        if (!packet.contains(IpV4Packet.class) || !packet.contains(TcpPacket.class)) {
            return;
        }
        
        IpV4Packet ip = packet.get(IpV4Packet.class);
        TcpPacket tcp = packet.get(TcpPacket.class);
        var header = tcp.getHeader();
        
        String flowKey = String.format("%s:%d->%s:%d",
            ip.getHeader().getSrcAddr().getHostAddress(),
            header.getSrcPort().valueAsInt(),
            ip.getHeader().getDstAddr().getHostAddress(),
            header.getDstPort().valueAsInt()
        );
        
        cleanupOldStates(timestamp);
        
        FlowState state = flowStates.computeIfAbsent(flowKey, k -> new FlowState());
        
        String packetType = identifyPacketType(header);
        if (packetType == null) return;
        
        state.events.add(new FlowState.PacketEvent(packet, timestamp, packetType));
        
        if (state.events.size() > 5) {
            state.events = state.events.subList(state.events.size() - 5, state.events.size());
        }
        
        detectReboundSequence(state, alerts, flowKey, packetNumber, flow);
    }
    
    private static String identifyPacketType(TcpPacket.TcpHeader header) {
        if (header.getSyn() && !header.getAck()) {
            return "SYN";
        } else if (header.getSyn() && header.getAck()) {
            return "SYNACK";
        } else if (header.getRst()) {
            return "RST";
        }
        return null;
    }
    
    private static void detectReboundSequence(FlowState state, List<Alert> alerts, 
                                              String flowKey, int packetNumber, String flow) {
        if (state.events.size() < 3) return;
        
        for (int i = 0; i <= state.events.size() - 3; i++) {
            FlowState.PacketEvent e1 = state.events.get(i);
            FlowState.PacketEvent e2 = state.events.get(i + 1);
            FlowState.PacketEvent e3 = state.events.get(i + 2);
            
            if ("SYN".equals(e1.type) && "SYNACK".equals(e2.type) && "RST".equals(e3.type)) {
                long delay = e3.timestamp - e1.timestamp;
                
                if (delay > 0 && delay <= MAX_DELAY_MS) {
                    String message = String.format("Rebond TCP détecté | Délai: %d ms", delay);
                    alerts.add(new Alert("R4", message, packetNumber, e3.timestamp, flow));
                    state.events.subList(i, i + 3).clear();
                    break;
                }
            }
        }
    }
    
    private static void cleanupOldStates(long currentTime) {
        Iterator<Map.Entry<String, FlowState>> it = flowStates.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, FlowState> entry = it.next();
            FlowState state = entry.getValue();
            
            if (!state.events.isEmpty()) {
                long lastEventTime = state.events.get(state.events.size() - 1).timestamp;
                if (currentTime - lastEventTime > STATE_TIMEOUT_MS) {
                    it.remove();
                }
            } else {
                it.remove();
            }
        }
    }
    
    public static void reset() {
        flowStates.clear();
    }
}