/*
===============================================================
RÈGLE R1 – DÉTECTION PAR ENTROPIE DU CHAMP IP IDENTIFICATION
===============================================================

Objectif :
Détecter les canaux cachés exploitant le champ IP Identification (IPID) comme
support de stockage de données.

Principe technique :
- En trafic normal, l'IPID présente une entropie élevée (aléatoire ou séquentiel)
- Un canal caché encode des données → régularité détectable par entropie faible
- Analyse sur fenêtre glissante de 50 paquets par flux IP

Méthode :
- Calcul de l'entropie de Shannon sur la distribution des valeurs IPID
- Seuil empirique : < 4.0 bits (sur 16 bits possibles) = suspect
- Normalisation correcte de l'entropie (0-16 bits)

Conformité :
- RFC 791 (IPv4) - champ Identification défini comme "valeur unique"
- Zander et al., "Covert Channels in IP ID" (IEEE Security 2007)
- Cahier des charges R1 : détection modulation IPID

Outils associés :
- tcprewrite --seed=12345 (génération de tests)
- tshark -r file.pcap -T fields -e ip.id (vérification)
- Wireshark statistiques IP ID
*/

package com.covertdetector.detector.rules;

import org.pcap4j.packet.IpV4Packet;
import com.covertdetector.detector.Alert;
import java.util.*;

public class RuleR1_IPIDEntropy {
    private static final int WINDOW_SIZE = 50;
    private static final double ENTROPY_THRESHOLD = 4.0;
    private static final long FLOW_TIMEOUT_MS = 300000;
    
    private static class FlowState {
        Deque<Integer> window = new ArrayDeque<>();
        long lastSeen;
    }
    
    private static final Map<String, FlowState> flowStates = new HashMap<>();
    private static long lastCleanup = System.currentTimeMillis();
    
    // NOUVELLE SIGNATURE : ajout de packetNumber et flow
    public static void check(IpV4Packet ip, List<Alert> alerts, long timestamp, int packetNumber, String flow) {
        if (timestamp - lastCleanup > 60000) {
            cleanupOldFlows(timestamp);
            lastCleanup = timestamp;
        }
        
        String flowKey = ip.getHeader().getSrcAddr().getHostAddress()
                + "->"
                + ip.getHeader().getDstAddr().getHostAddress();
        
        int ipId = ip.getHeader().getIdentificationAsInt() & 0xFFFF;
        
        FlowState state = flowStates.computeIfAbsent(flowKey, k -> new FlowState());
        state.lastSeen = timestamp;
        
        state.window.addLast(ipId);
        if (state.window.size() > WINDOW_SIZE) {
            state.window.removeFirst();
        }
        
        if (state.window.size() == WINDOW_SIZE) {
            double entropy = calculateEntropy(state.window);
            
            if (entropy < ENTROPY_THRESHOLD) {
                String message = String.format("Entropie IP ID faible: %.2f bits (seuil: %.1f)", 
                    entropy, ENTROPY_THRESHOLD);
                alerts.add(new Alert("R1", message, packetNumber, timestamp, flow));
            }
        }
    }
    
    private static double calculateEntropy(Collection<Integer> values) {
        if (values.isEmpty()) return 0.0;
        
        Map<Integer, Integer> freq = new HashMap<>();
        values.forEach(v -> freq.put(v, freq.getOrDefault(v, 0) + 1));
        
        double entropy = 0.0;
        int n = values.size();
        
        for (int count : freq.values()) {
            double p = (double) count / n;
            if (p > 0) {
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        
        return entropy;
    }
    
    private static void cleanupOldFlows(long currentTime) {
        Iterator<Map.Entry<String, FlowState>> it = flowStates.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, FlowState> entry = it.next();
            if (currentTime - entry.getValue().lastSeen > FLOW_TIMEOUT_MS) {
                it.remove();
            }
        }
    }
    
    public static void reset() {
        flowStates.clear();
        lastCleanup = System.currentTimeMillis();
    }
}