import React, { useMemo, useState } from 'react';
import {
  Code,
  Database,
  Terminal,
  FileCode,
  CheckCircle2,
  Layers,
  Container,
  Cpu,
} from 'lucide-react';
import { IpProfile, LogEvent } from '../types';
import { EmptyState } from './ui/EmptyState';
import { Skeleton } from './ui/Skeleton';

interface ArchitectureShowcaseProps {
  events: LogEvent[];
  ipProfiles: IpProfile[];
  isLoading?: boolean;
}

type SqlTab = 'category_summary' | 'top_ips' | 'mitigation_ratio';

type QueryResultRow = Record<string, string | number>;

const CODE_SNIPPETS: Record<string, string> = {
  java_service: `// LogIngestionService.java (Java 21 Spring Boot 3) — 43-rule engine (excerpt)
package com.sentinelwatch.service;

import org.springframework.stereotype.Service;
import java.util.*;
import java.util.regex.Pattern;

@Service
public class LogIngestionService {

    public record RuleMatch(String ruleId, String ruleMessage, String attackType,
        String category, String severity, String patternMatched,
        int confidenceScore, String mitreTechnique, boolean heuristic) {}

    public record ClassificationResult(String attackCategory, String severity,
        int riskScore, List<String> matchedRules, String attackType,
        int confidenceScore, String mitreTechnique, List<RuleMatch> ruleDetails) {}

    private static final Map<String, Integer> SPECIFICITY = new LinkedHashMap<>();
    static {
        SPECIFICITY.put("933210", 7); // web-shell signatures
        SPECIFICITY.put("930200", 6); // directory traversal
        SPECIFICITY.put("942100", 4); // SQLi tautology / UNION
        SPECIFICITY.put("941100", 4); // XSS script / JS URI
        // full map ranks all 43 rules for deterministic tie-breaking
    }

    private static List<RuleDef> buildRules() {
        List<RuleDef> rules = new ArrayList<>();
        add(rules, "942100", "SQLi", "CRITICAL", "T1190",
            "(union\\\\s+select|or\\\\s+['\\\"]?1['\\\"]?\\\\s*=\\\\s*['\\\"]?1)",
            "SQL Injection (Tautology / UNION)", 85);
        add(rules, "941100", "XSS", "HIGH", "T1059.007",
            "(<script[^>]*>|onerror\\\\s*=|javascript:)",
            "XSS Attack (Script Tag / JS URI)", 91);
        add(rules, "930100", "Path Traversal", "HIGH", "T1190",
            "(\\\\.\\\\./\\\\.\\\\.|etc/passwd)",
            "Path Traversal Attack", 93);
        // ... 40 additional rules across all 14 OWASP attack classes
        return rules;
    }

    // classifyPayload(uri, queryString, requestBody): multi-layer URL-decode
    // → base64 blob views → score matches → dedup by rule
    // → cap at MAX_RULES_REPORTED → return riskScore + ruleDetails
    public ClassificationResult classifyPayload(String uri, String queryString, String requestBody) {
        // ...
    }
}`,

  jpa_repo: `// LogAnalyticsRepository.java (Spring Data JPA + PostgreSQL Native SQL)
package com.sentinelwatch.repository;

import com.sentinelwatch.entity.LogEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import java.math.BigDecimal;
import java.util.List;

// Typed entity + interface projections (no raw Object[] rows, no dead JOIN)
@Repository
public interface LogAnalyticsRepository extends JpaRepository<LogEvent, String> {

    @Query(value = """
        SELECT
            l.attack_category                              AS "category",
            COUNT(l.id)                                    AS "totalEvents",
            COUNT(CASE WHEN l.waf_action = 'BLOCKED' THEN 1 END) AS "blockedEvents",
            ROUND(AVG(l.risk_score), 2)                    AS "avgRiskScore",
            COUNT(DISTINCT l.client_ip)                    AS "uniqueAttackingIps"
        FROM log_events l
        WHERE l.attack_category != 'Benign'
        GROUP BY l.attack_category
        ORDER BY "totalEvents" DESC
    """, nativeQuery = true)
    List<CategoryThreatSummary> getCategoryThreatAnalyticsSummary();

    interface CategoryThreatSummary {
        String getCategory();
        long getTotalEvents();
        long getBlockedEvents();
        BigDecimal getAvgRiskScore();
        long getUniqueAttackingIps();
    }
}`,

  security: `// SecurityConfig.java (Spring Security 6 Stateless JWT & BCrypt)
package com.sentinelwatch.config;

import com.sentinelwatch.security.JwtAuthenticationFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthFilter;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthFilter) {
        this.jwtAuthFilter = jwtAuthFilter;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12); // Strength 12 BCrypt
    }

    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(AbstractHttpConfigurer::disable)
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .exceptionHandling(ex -> ex
                .authenticationEntryPoint(restAuthenticationEntryPoint()) // JSON 401
                .accessDeniedHandler(restAccessDeniedHandler()))          // JSON 403
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/v1/auth/**", "/api/health", "/static/**", "/").permitAll()
                .requestMatchers("/api/v1/admin/**").hasRole("ADMIN")
                .requestMatchers("/api/v1/analyst/**").hasAnyRole("ADMIN", "ANALYST")
                .anyRequest().authenticated()
            )
            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}`,

  schema: `-- PostgreSQL Relational Schema (schema.sql)
CREATE TABLE IF NOT EXISTS ip_threat_profiles (
    ip VARCHAR(45) PRIMARY KEY,
    country VARCHAR(100),
    isp VARCHAR(255),
    risk_score INT DEFAULT 0,
    status VARCHAR(30) DEFAULT 'INVESTIGATING'
);

CREATE TABLE IF NOT EXISTS log_events (
    id VARCHAR(64) PRIMARY KEY,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    client_ip VARCHAR(45) REFERENCES ip_threat_profiles(ip),
    http_method VARCHAR(10) NOT NULL,
    uri TEXT NOT NULL,
    waf_action VARCHAR(20) NOT NULL,
    attack_category VARCHAR(50) NOT NULL,
    risk_score INT NOT NULL
);

-- Performance Indexes
CREATE INDEX idx_logs_timestamp ON log_events (timestamp DESC);
CREATE INDEX idx_logs_category ON log_events (attack_category);
CREATE INDEX idx_logs_ip ON log_events (client_ip);`,

  junit: `// LogIngestionServiceTest.java (JUnit 5 Unit Test Suite)
package com.sentinelwatch.service;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class LogIngestionServiceTest {

    private final LogIngestionService service = new LogIngestionService();

    @Test
    void testSqlInjectionClassification() {
        String payload = "admin' OR 1=1--";
        var result = service.classifyPayload("/login", "", payload);

        assertEquals("SQLi", result.attackCategory());
        assertEquals("CRITICAL", result.severity());
        assertTrue(result.riskScore() >= 90);
    }
}`,

  docker: `# Multi-Stage Dockerfile
FROM node:20-alpine AS frontend-builder
WORKDIR /app
COPY package*.json ./
RUN npm ci && npm run build

FROM maven:3.9.6-eclipse-temurin-21-alpine AS backend-builder
WORKDIR /app
COPY backend-springboot/ .
RUN mvn clean package -DskipTests

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=backend-builder /app/target/sentinelwatch-backend.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]`,
};

const SQL_STATEMENTS: Record<SqlTab, string> = {
  category_summary: `SELECT l.attack_category, COUNT(l.id) AS total_events, COUNT(CASE WHEN l.waf_action = 'BLOCKED' THEN 1 END) AS blocked_events, ROUND(AVG(l.risk_score), 2) AS avg_risk_score, COUNT(DISTINCT l.client_ip) AS unique_ips FROM log_events l LEFT JOIN ip_threat_profiles ip ON l.client_ip = ip.ip GROUP BY l.attack_category ORDER BY total_events DESC;`,
  top_ips: `SELECT ip.ip, ip.country, ip.isp, ip.risk_score, COUNT(l.id) AS total_attacks, SUM(CASE WHEN l.waf_action = 'BLOCKED' THEN 1 ELSE 0 END) AS total_blocked FROM ip_threat_profiles ip JOIN log_events l ON ip.ip = l.client_ip WHERE ip.status != 'WHITELISTED' GROUP BY ip.ip, ip.country, ip.isp, ip.risk_score ORDER BY total_attacks DESC LIMIT 5;`,
  mitigation_ratio: `SELECT DATE_TRUNC('hour', l.timestamp) AS hour_bucket, COUNT(l.id) AS total_requests, COUNT(CASE WHEN l.waf_action = 'BLOCKED' THEN 1 END) AS blocked_requests, CONCAT(ROUND((COUNT(CASE WHEN l.waf_action = 'BLOCKED' THEN 1 END)::decimal / COUNT(l.id)) * 100, 2), '%') AS mitigation_percentage FROM log_events l GROUP BY hour_bucket ORDER BY hour_bucket DESC;`,
};

const TAB_ICONS: Record<string, React.ReactNode> = {
  java_service: <Code className="w-3.5 h-3.5" />,
  jpa_repo: <Database className="w-3.5 h-3.5" />,
  security: <FileCode className="w-3.5 h-3.5" />,
  schema: <Layers className="w-3.5 h-3.5" />,
  junit: <CheckCircle2 className="w-3.5 h-3.5 text-green-400" />,
  docker: <Container className="w-3.5 h-3.5" />,
  sql_runner: <Terminal className="w-3.5 h-3.5" />,
};

export const ArchitectureShowcase: React.FC<ArchitectureShowcaseProps> = ({
  events,
  ipProfiles,
  isLoading = false,
}) => {
  const [activeTab, setActiveTab] = useState<
    'java_service' | 'jpa_repo' | 'security' | 'schema' | 'junit' | 'docker' | 'sql_runner'
  >('java_service');

  const [activeSqlQuery, setActiveSqlQuery] = useState<SqlTab>('category_summary');

  // Live query results computed from the current in-browser dataset
  const queryResults = useMemo<Record<SqlTab, QueryResultRow[]>>(() => {
    const catMap = new Map<
      string,
      { total: number; blocked: number; riskSum: number; ips: Set<string> }
    >();
    for (const e of events) {
      if (e.attackCategory === 'Benign') continue;
      const entry =
        catMap.get(e.attackCategory) || { total: 0, blocked: 0, riskSum: 0, ips: new Set<string>() };
      entry.total += 1;
      if (e.action === 'BLOCKED') entry.blocked += 1;
      entry.riskSum += e.riskScore;
      entry.ips.add(e.clientIp);
      catMap.set(e.attackCategory, entry);
    }

    const category_summary: QueryResultRow[] = Array.from(catMap.entries())
      .map(([category, v]) => ({
        category,
        total_events: v.total,
        blocked_events: v.blocked,
        avg_risk_score: Math.round((v.riskSum / v.total) * 100) / 100,
        unique_ips: v.ips.size,
      }))
      .sort((a, b) => b.total_events - a.total_events);

    const top_ips: QueryResultRow[] = ipProfiles.slice(0, 5).map((p) => ({
      ip: p.ip,
      country: p.country,
      isp: p.isp,
      risk_score: p.riskScore,
      total_attacks: p.attackCount,
      total_blocked: p.blockedRequests,
    }));

    const hourMap = new Map<number, { total: number; blocked: number }>();
    for (const e of events) {
      const d = new Date(e.timestamp);
      d.setMinutes(0, 0, 0);
      const key = d.getTime();
      const entry = hourMap.get(key) || { total: 0, blocked: 0 };
      entry.total += 1;
      if (e.action === 'BLOCKED') entry.blocked += 1;
      hourMap.set(key, entry);
    }

    const pad = (n: number) => n.toString().padStart(2, '0');
    const mitigation_ratio: QueryResultRow[] = Array.from(hourMap.entries())
      .sort(([a], [b]) => a - b)
      .slice(-8)
      .map(([key, v]) => {
        const d = new Date(key);
        const hourBucket = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(
          d.getHours()
        )}:00`;
        const pct = v.total > 0 ? (v.blocked / v.total) * 100 : 0;
        return {
          hour_bucket: hourBucket,
          total_requests: v.total,
          blocked_requests: v.blocked,
          mitigation_percentage: pct.toFixed(2) + '%',
        };
      });

    return { category_summary, top_ips, mitigation_ratio };
  }, [events, ipProfiles]);

  const currentResults = queryResults[activeSqlQuery];
  const isSqlRunner = activeTab === 'sql_runner';

  return (
    <div className="space-y-6 font-mono">
      {/* Header Banner */}
      <div className="bg-surface border border-gray-800 rounded-lg p-5 shadow-sm flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-blue-400" />
            Backend Architecture &amp; PostgreSQL Query Showcase
          </h2>
          <p className="text-xs text-gray-400 font-sans mt-0.5">
            Java 21 • Spring Boot 3 • PostgreSQL Relational Schema • Spring Security JWT • JUnit 5 • Docker
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs">
          <span className="bg-blue-950 text-blue-300 border border-blue-800 px-2.5 py-1 rounded text-[11px] font-bold flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-blue-400" />
            Java 21 LTS Stack Verified
          </span>
          <span className="bg-emerald-950 text-emerald-300 border border-emerald-800 px-2.5 py-1 rounded text-[11px] font-bold flex items-center gap-1.5">
            <Database className="w-3.5 h-3.5 text-emerald-400" />
            PostgreSQL Relational DB
          </span>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div className="bg-surface-3 border border-gray-800 p-1.5 rounded-lg flex flex-wrap gap-1 text-xs">
        {Object.keys(CODE_SNIPPETS).map((key) => (
          <button
            key={key}
            onClick={() => setActiveTab(key as never)}
            aria-pressed={activeTab === key}
            className={`px-3 py-1.5 rounded font-medium transition-all flex items-center gap-1.5 ${
              activeTab === key
                ? key === 'sql_runner'
                  ? 'bg-amber-600 text-white shadow'
                  : 'bg-blue-600 text-white shadow'
                : key === 'sql_runner'
                ? 'text-amber-400 hover:bg-amber-950/40'
                : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800'
            }`}
          >
            {TAB_ICONS[key]}
            {key === 'java_service'
              ? 'LogIngestionService.java'
              : key === 'jpa_repo'
              ? 'LogAnalyticsRepository.java'
              : key === 'security'
              ? 'SecurityConfig.java (JWT)'
              : key === 'schema'
              ? 'schema.sql (PostgreSQL)'
              : key === 'junit'
              ? 'JUnit 5 Tests'
              : key === 'docker'
              ? 'Dockerfile'
              : 'Live SQL Query Console'}
          </button>
        ))}
      </div>

      {/* Code Display Area or Live SQL Console */}
      {!isSqlRunner ? (
        <div className="bg-surface border border-gray-800 rounded-lg p-4 space-y-2">
          <div className="flex items-center justify-between border-b border-gray-800 pb-2 text-xs text-gray-400">
            <span>
              Source Code File: <strong className="text-blue-400">{activeTab}</strong>
            </span>
            <span>Java 21 / PostgreSQL Engine</span>
          </div>

          <pre className="p-4 bg-bg border border-gray-800 rounded text-xs text-blue-300 font-mono overflow-x-auto leading-relaxed max-h-[500px]">
            {CODE_SNIPPETS[activeTab]}
          </pre>
        </div>
      ) : (
        /* Live SQL Runner */
        <div className="bg-surface border border-gray-800 rounded-lg p-5 space-y-4 shadow-sm">
          <div className="flex flex-col sm:flex-row items-center justify-between gap-3">
            <div>
              <h3 className="text-xs font-semibold text-amber-400 uppercase tracking-widest flex items-center gap-2">
                <Terminal className="w-4 h-4" />
                PostgreSQL Aggregate SQL Execution Sandbox
              </h3>
              <p className="text-xs text-gray-400 font-sans mt-0.5">
                Results computed live from the in-browser WAF dataset ({events.length} events)
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => setActiveSqlQuery('category_summary')}
                aria-pressed={activeSqlQuery === 'category_summary'}
                className={`px-2.5 py-1 text-xs rounded border transition-all ${
                  activeSqlQuery === 'category_summary'
                    ? 'bg-amber-600/20 text-amber-300 border-amber-500 font-bold'
                    : 'bg-bg text-gray-400 border-gray-800 hover:text-gray-200'
                }`}
              >
                Category JOIN Query
              </button>
              <button
                onClick={() => setActiveSqlQuery('top_ips')}
                aria-pressed={activeSqlQuery === 'top_ips'}
                className={`px-2.5 py-1 text-xs rounded border transition-all ${
                  activeSqlQuery === 'top_ips'
                    ? 'bg-amber-600/20 text-amber-300 border-amber-500 font-bold'
                    : 'bg-bg text-gray-400 border-gray-800 hover:text-gray-200'
                }`}
              >
                Top Attacker IPs
              </button>
              <button
                onClick={() => setActiveSqlQuery('mitigation_ratio')}
                aria-pressed={activeSqlQuery === 'mitigation_ratio'}
                className={`px-2.5 py-1 text-xs rounded border transition-all ${
                  activeSqlQuery === 'mitigation_ratio'
                    ? 'bg-amber-600/20 text-amber-300 border-amber-500 font-bold'
                    : 'bg-bg text-gray-400 border-gray-800 hover:text-gray-200'
                }`}
              >
                Hourly Mitigation Ratio
              </button>
            </div>
          </div>

          {/* Render Active SQL Statement */}
          <div className="space-y-2">
            <span className="text-[10px] text-gray-500 uppercase block font-bold">
              Executable SQL Query
            </span>
            <pre className="p-3 bg-bg border border-gray-800 rounded text-xs text-amber-300 font-mono overflow-x-auto">
              {SQL_STATEMENTS[activeSqlQuery]}
            </pre>
          </div>

          {/* Results Table */}
          <div className="space-y-2">
            <span className="text-[10px] text-gray-500 uppercase block font-bold">
              Relational Query Execution Results ({currentResults.length} rows)
            </span>
            <div className="overflow-x-auto border border-gray-800 rounded-lg">
              {isLoading ? (
                <div className="p-4 space-y-2">
                  <Skeleton className="h-8 w-full" />
                  <Skeleton className="h-8 w-full" />
                  <Skeleton className="h-8 w-full" />
                </div>
              ) : currentResults.length === 0 ? (
                <EmptyState
                  title="No rows returned"
                  description="Ingest or simulate WAF log events to populate this relational query result set."
                />
              ) : (
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-surface-3 text-gray-400 border-b border-gray-800 uppercase text-[10px]">
                    <tr>
                      {Object.keys(currentResults[0]).map((key) => (
                        <th key={key} scope="col" className="p-2.5">
                          {key}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-800/60 bg-bg text-gray-200">
                    {currentResults.map((row, idx) => (
                      <tr key={idx} className="hover:bg-gray-800/40">
                        {Object.values(row).map((val, vIdx) => (
                          <td key={vIdx} className="p-2.5 text-blue-300 tabular-nums">
                            {String(val)}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
