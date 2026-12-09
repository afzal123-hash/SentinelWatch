package com.sentinelwatch.entity;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.time.ZoneId;

@Entity
public class IpThreatProfile {

    @Id
    private String ip; // stored as VARCHAR(45) PRIMARY KEY

    private String country;

    private String countryCode;

    private String city;

    private String isp;

    private String asn;

    private int riskScore; // 0-100, CHECK: risk_score BETWEEN 0 AND 100

    private int totalRequests; // default 0

    private int blockedRequests; // default 0

    private int attackCount; // default 0

    private String status; // INVESTIGATING, ACTIVE_ATTACKER, BLOCKED, WHITELISTED, MONITORING
                 // CHECK: status IN ('INVESTIGATING','ACTIVE_ATTACKER','BLOCKED','WHITELISTED','MONITORING')

    private java.time.OffsetDateTime firstSeen; // default CURRENT_TIMESTAMP

    private java.time.OffsetDateTime lastSeen; // default CURRENT_TIMESTAMP

    // Getters/Setters for JPA
    public String getIp() { return ip; }
    public void setIp(String ip) { this.ip = ip; }
    public String getCountry() { return country; }
    public void setCountry(String country) { this.country = country; }
    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }
    public String getCity() { return city; }
    public void setCity(String city) { this.city = city; }
    public String getIsp() { return isp; }
    public void setIsp(String isp) { this.isp = isp; }
    public String getAsn() { return asn; }
    public void setAsn(String asn) { this.asn = asn; }
    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }
    public int getTotalRequests() { return totalRequests; }
    public void setTotalRequests(int totalRequests) { this.totalRequests = totalRequests; }
    public int getBlockedRequests() { return blockedRequests; }
    public void setBlockedRequests(int blockedRequests) { this.blockedRequests = blockedRequests; }
    public int getAttackCount() { return attackCount; }
    public void setAttackCount(int attackCount) { this.attackCount = attackCount; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public java.time.OffsetDateTime getFirstSeen() { return firstSeen; }
    public void setFirstSeen(java.time.OffsetDateTime firstSeen) { this.firstSeen = firstSeen; }
    public java.time.OffsetDateTime getLastSeen() { return lastSeen; }
    public void setLastSeen(java.time.OffsetDateTime lastSeen) { this.lastSeen = lastSeen; }
}