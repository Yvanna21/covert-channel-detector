/*
===============================================================
CLASSE ALERT - REPRÉSENTATION STRUCTURÉE D'UNE ALERTE
===============================================================

Objectif :
Représenter de manière structurée une alerte de détection
avec toutes les métadonnées nécessaires pour un affichage élégant.

Caractéristiques :
- Stockage des informations complètes (règle, message, paquet, etc.)
- Méthodes de formatage pour l'affichage console
- Comparaison et tri facilités
- Export JSON structuré
*/

package com.covertdetector.detector;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class Alert implements Comparable<Alert> {
    private final String rule;
    private final String message;
    private final int packetNumber;
    private final long timestamp;
    private final String flow;
    private final String severity;
    private final LocalDateTime detectionTime;
    
    public Alert(String rule, String message, int packetNumber, long timestamp, String flow) {
        this.rule = rule;
        this.message = message;
        this.packetNumber = packetNumber;
        this.timestamp = timestamp;
        this.flow = flow;
        this.severity = calculateSeverity(rule);
        this.detectionTime = LocalDateTime.now();
    }
    
    public String getRule() { return rule; }
    public String getMessage() { return message; }
    public int getPacketNumber() { return packetNumber; }
    public long getTimestamp() { return timestamp; }
    public String getFlow() { return flow; }
    public String getSeverity() { return severity; }
    public LocalDateTime getDetectionTime() { return detectionTime; }
    
    private String calculateSeverity(String rule) {
        switch (rule) {
            case "R1": return "MOYENNE";
            case "R2": return "ÉLEVÉE";
            case "R4": return "CRITIQUE";
            case "R5": return "ÉLEVÉE";
            default: return "FAIBLE";
        }
    }
    
    public String formatCompact() {
        String severityIcon = getSeverityIcon();
        return String.format("%s [Paquet %6d] %-8s | %-25s | %s",
            severityIcon,
            packetNumber,
            "Règle " + rule,
            truncate(flow, 25),
            message
        );
    }
    
    private String getSeverityIcon() {
        switch (severity) {
            case "CRITIQUE": return "🔴";
            case "ÉLEVÉE":   return "🟠";
            case "MOYENNE":  return "🟡";
            default:         return "⚪";
        }
    }
    
    private String truncate(String text, int maxLength) {
        if (text.length() <= maxLength) return text;
        return text.substring(0, maxLength - 3) + "...";
    }
    
    @Override
    public int compareTo(Alert other) {
        int ruleCompare = this.rule.compareTo(other.rule);
        if (ruleCompare != 0) return ruleCompare;
        return Integer.compare(this.packetNumber, other.packetNumber);
    }
    
    @Override
    public String toString() {
        return formatCompact();
    }
}