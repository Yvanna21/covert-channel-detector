/*
===============================================================
GÉNÉRATEUR DE RAPPORTS AMÉLIORÉ
===============================================================

Améliorations :
- Affichage groupé par type d'alerte
- Tri chronologique dans chaque catégorie
- Design visuel ergonomique
- Barres de progression et séparateurs
*/

package com.covertdetector.report;

import com.covertdetector.detector.Alert;
import java.util.List;
import java.io.FileWriter;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

public class ReportGenerator {
    
    public static void displayConsoleReport(List<Alert> alerts, String pcapFile, int totalPackets) {
        System.out.println("\n" + "═".repeat(80));
        System.out.println(" 📊 ANALYSE COMPLÈTE - DÉTECTEUR DE CANAUX CACHÉS");
        System.out.println("═".repeat(80));
        
        System.out.println(" 📋 MÉTADONNÉES");
        System.out.println(" ─".repeat(40));
        System.out.printf("   📁 Fichier    : %s\n", pcapFile);
        System.out.printf("   📦 Paquets    : %d analysés\n", totalPackets);
        System.out.printf("   🕐 Date       : %s\n", 
            LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")));
        System.out.printf("   🔍 Alertes    : %d détectées\n\n", alerts.size());
        
        if (alerts.isEmpty()) {
            displayNoThreatsFound();
        } else {
            displayAlertsByCategory(alerts);
            displaySummaryStatistics(alerts);
        }
        
        System.out.println("\n" + "═".repeat(80));
        System.out.println(" ✅ Analyse terminée avec succès");
        System.out.println("═".repeat(80));
    }
    
    private static void displayAlertsByCategory(List<Alert> alerts) {
        Map<String, List<Alert>> alertsByRule = alerts.stream()
            .collect(Collectors.groupingBy(Alert::getRule));
        
        String[] ruleOrder = {"R1", "R2", "R4", "R5"};
        
        for (String rule : ruleOrder) {
            List<Alert> ruleAlerts = alertsByRule.get(rule);
            if (ruleAlerts != null && !ruleAlerts.isEmpty()) {
                displayRuleSection(rule, ruleAlerts);
            }
        }
    }
    
    private static void displayRuleSection(String rule, List<Alert> ruleAlerts) {
        String ruleName = getFullRuleName(rule);
        String ruleDescription = getRuleDescription(rule);
        
        System.out.println(" " + "─".repeat(78));
        System.out.printf(" 🔍 %s - %s (%d alerte%s)\n", 
            rule, ruleName, ruleAlerts.size(), ruleAlerts.size() > 1 ? "s" : "");
        System.out.println(" " + "─".repeat(78));
        System.out.println(" " + ruleDescription);
        System.out.println();
        
        for (Alert alert : ruleAlerts) {
            System.out.println("   " + alert.formatCompact());
        }
        
        System.out.println();
    }
    
    private static void displayNoThreatsFound() {
        System.out.println(" " + "─".repeat(78));
        System.out.println(" ✅ AUCUNE MENACE DÉTECTÉE");
        System.out.println(" " + "─".repeat(78));
        System.out.println("   Le trafic analysé ne présente pas d'anomalies caractéristiques");
        System.out.println("   des canaux cachés IP/TCP.");
        System.out.println();
        System.out.println("   📝 Recommandation : Surveillance réseau standard suffisante.");
        System.out.println();
    }
    
    private static void displaySummaryStatistics(List<Alert> alerts) {
        System.out.println(" 📈 STATISTIQUES RÉCAPITULATIVES");
        System.out.println(" " + "─".repeat(40));
        
        Map<String, Long> counts = alerts.stream()
            .collect(Collectors.groupingBy(Alert::getRule, Collectors.counting()));
        
        System.out.printf("   R1 - Entropie IPID        : %2d alerte(s)\n", counts.getOrDefault("R1", 0L));
        System.out.printf("   R2 - Bit réservé IP       : %2d alerte(s)\n", counts.getOrDefault("R2", 0L));
        System.out.printf("   R4 - Rebond TCP           : %2d alerte(s)\n", counts.getOrDefault("R4", 0L));
        System.out.printf("   R5 - Bits TCP/URG         : %2d alerte(s)\n", counts.getOrDefault("R5", 0L));
        
        int riskLevel = calculateRiskLevel(alerts.size());
        String riskEmoji = getRiskEmoji(riskLevel);
        
        System.out.println();
        System.out.println(" ⚠️  NIVEAU DE RISQUE GLOBAL");
        System.out.println(" " + "─".repeat(40));
        System.out.printf("   %s %d/10 - %s\n", 
            riskEmoji, riskLevel, getRiskDescription(riskLevel));
        System.out.println();
        System.out.println(" 💡 RECOMMANDATIONS");
        System.out.println(" " + "─".repeat(40));
        displayRecommendations(alerts.size());
    }
    
    private static String getFullRuleName(String rule) {
        switch (rule) {
            case "R1": return "Entropie IPID anormale";
            case "R2": return "Bit réservé IP activé";
            case "R4": return "Rebond TCP suspect";
            case "R5": return "Anomalies TCP réservés/URG";
            default: return "Règle inconnue";
        }
    }
    
    private static String getRuleDescription(String rule) {
        switch (rule) {
            case "R1": return "   Détection de canaux cachés utilisant le champ IP Identification";
            case "R2": return "   Détection du bit réservé IP (Evil Bit) activé";
            case "R4": return "   Détection de séquences TCP anormales (SYN→SYN/ACK→RST)";
            case "R5": return "   Détection d'utilisation illicite des bits réservés TCP";
            default: return "";
        }
    }
    
    private static int calculateRiskLevel(int alertCount) {
        if (alertCount == 0) return 1;
        if (alertCount <= 2) return 3;
        if (alertCount <= 5) return 5;
        if (alertCount <= 10) return 7;
        if (alertCount <= 20) return 9;
        return 10;
    }
    
    private static String getRiskEmoji(int riskLevel) {
        if (riskLevel >= 9) return "🔴";
        if (riskLevel >= 7) return "🟠";
        if (riskLevel >= 5) return "🟡";
        return "🟢";
    }
    
    private static String getRiskDescription(int riskLevel) {
        if (riskLevel >= 9) return "RISQUE CRITIQUE - Investigation immédiate";
        if (riskLevel >= 7) return "RISQUE ÉLEVÉ - Surveillance renforcée";
        if (riskLevel >= 5) return "RISQUE MODÉRÉ - Vérification recommandée";
        if (riskLevel >= 3) return "RISQUE FAIBLE - Surveillance normale";
        return "RISQUE NÉGLIGEABLE";
    }
    
    private static void displayRecommendations(int alertCount) {
        if (alertCount > 15) {
            System.out.println("   • 🔴 Isolation immédiate du segment réseau");
            System.out.println("   • 🔴 Audit complet des systèmes");
            System.out.println("   • 🔴 Notification SOC/CSIRT");
        } else if (alertCount > 7) {
            System.out.println("   • 🟠 Surveillance renforcée 24/7");
            System.out.println("   • 🟠 Analyse des logs");
            System.out.println("   • 🟠 Vérification pare-feu");
        } else if (alertCount > 3) {
            System.out.println("   • 🟡 Vérification configurations");
            System.out.println("   • 🟡 Analyse flux suspects");
            System.out.println("   • 🟡 Documentation incidents");
        } else {
            System.out.println("   • 🟢 Surveillance normale");
            System.out.println("   • 🟢 Vérification ponctuelle");
            System.out.println("   • 🟢 Mise à jour systèmes");
        }
    }
    
    public static void exportToJSON(List<Alert> alerts, String pcapFile, int totalPackets, String outputPath) {
        try (FileWriter writer = new FileWriter(outputPath)) {
            Map<String, Long> ruleCounts = alerts.stream()
                .collect(Collectors.groupingBy(Alert::getRule, Collectors.counting()));
            
            writer.write("{\n");
            writer.write("  \"metadata\": {\n");
            writer.write("    \"analysis_tool\": \"CovertChannelDetector v1.2\",\n");
            writer.write("    \"pcap_file\": \"" + escapeJSON(pcapFile) + "\",\n");
            writer.write("    \"analysis_date\": \"" + LocalDateTime.now().toString() + "\",\n");
            writer.write("    \"total_packets\": " + totalPackets + ",\n");
            writer.write("    \"total_alerts\": " + alerts.size() + ",\n");
            writer.write("    \"risk_level\": " + calculateRiskLevel(alerts.size()) + ",\n");
            writer.write("    \"rule_breakdown\": {\n");
            writer.write("      \"R1\": " + ruleCounts.getOrDefault("R1", 0L) + ",\n");
            writer.write("      \"R2\": " + ruleCounts.getOrDefault("R2", 0L) + ",\n");
            writer.write("      \"R4\": " + ruleCounts.getOrDefault("R4", 0L) + ",\n");
            writer.write("      \"R5\": " + ruleCounts.getOrDefault("R5", 0L) + "\n");
            writer.write("    }\n");
            writer.write("  },\n");
            
            writer.write("  \"alerts\": [\n");
            for (int i = 0; i < alerts.size(); i++) {
                Alert alert = alerts.get(i);
                writer.write("    {\n");
                writer.write("      \"id\": " + (i + 1) + ",\n");
                writer.write("      \"rule\": \"" + alert.getRule() + "\",\n");
                writer.write("      \"severity\": \"" + alert.getSeverity() + "\",\n");
                writer.write("      \"packet_number\": " + alert.getPacketNumber() + ",\n");
                writer.write("      \"flow\": \"" + escapeJSON(alert.getFlow()) + "\",\n");
                writer.write("      \"message\": \"" + escapeJSON(alert.getMessage()) + "\",\n");
                writer.write("      \"timestamp\": \"" + alert.getDetectionTime().toString() + "\"\n");
                writer.write("    }" + (i < alerts.size() - 1 ? "," : "") + "\n");
            }
            writer.write("  ]\n");
            writer.write("}\n");
            
            System.out.println(" ✅ Rapport JSON exporté : " + outputPath);
        } catch (IOException e) {
            System.err.println(" ❌ Erreur lors de l'export JSON : " + e.getMessage());
        }
    }
    
    private static String escapeJSON(String text) {
        if (text == null) return "";
        return text.replace("\\", "\\\\")
                   .replace("\"", "\\\"")
                   .replace("\n", "\\n")
                   .replace("\r", "\\r")
                   .replace("\t", "\\t");
    }
}