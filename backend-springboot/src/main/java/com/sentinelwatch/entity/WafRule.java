package com.sentinelwatch.entity;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.time.LocalDateTime;

@Entity
public class WafRule {

    @Id
    private String ruleId;

    private String name;

    private String pattern;

    private String severity; // CRITICAL / HIGH / MEDIUM / LOW / BENIGN

    private String owaspCategory; // SQLi, XSS, Path Traversal, SSRF, Command Injection, Scanner / Bot, Benign

    private String mitreTechnique; // e.g. T1190, T1059.007

    private LocalDateTime createdDate = LocalDateTime.now();

    // Getters/Setters omitted for brevity — Spring Data JPA uses them
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getPattern() { return pattern; }
    public void setPattern(String pattern) { this.pattern = pattern; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getOwaspCategory() { return owaspCategory; }
    public void setOwaspCategory(String owaspCategory) { this.owaspCategory = owaspCategory; }
    public String getMitreTechnique() { return mitreTechnique; }
    public void setMitreTechnique(String mitreTechnique) { this.mitreTechnique = mitreTechnique; }
    public LocalDateTime getCreatedDate() { return createdDate; }
    public void setCreatedDate(LocalDateTime createdDate) { this.createdDate = createdDate; }
}