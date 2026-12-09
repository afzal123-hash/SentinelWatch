package com.sentinelwatch.config;

import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.sentinelwatch.entity.WafRule;
import com.sentinelwatch.repository.WafRuleRepository;
import jakarta.annotation.PostConstruct;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Component;
import java.io.File;
import java.util.*;

@Component
public class RuleLoader {

    @PersistenceContext
    private EntityManager em;

    private final Map<String, WafRule> ruleMap = new HashMap<>();
    private final List<WafRule> ruleList = new ArrayList<>();

    @PostConstruct
    public void load() {
        // Load from YAML resource
        List<WafRule> yamlRules = loadFromYaml("rules.yaml");
        // Load any DB rules ( Flyway-initialized or admin-added )
        List<WafRule> dbRules = em.createQuery("select r from WafRule r", WafRule.class).getResultList();

        // Merge: YAML rules take priority (idempotent), then fill gaps from DB
        for (WafRule yaml : yamlRules) {
            ruleMap.put(yaml.getRuleId(), yaml);
            ruleList.add(yaml);
        }
        for (WafRule db : dbRules) {
            if (!ruleMap.containsKey(db.getRuleId())) {
                ruleMap.put(db.getRuleId(), db);
                ruleList.add(db);
            }
        }
    }

    private List<WafRule> loadFromYaml(String resource) {
        List<WafRule> rules = new ArrayList<>();
        try {
            File file = new File(getClass().getClassLoader().getResource(resource).getFile());
            YAMLFactory factory = new YAMLFactory();
            java.util.List<Object> data = new com.fasterxml.jackson.databind.ObjectMapper(new factory()).readValue(file, java.util.List.class);
            for (Object node : data) {
                if (node instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> map = (Map<String, Object>) node;
                    WafRule rule = new WafRule();
                    rule.setRuleId((String) map.get("id"));
                    rule.setName((String) map.get("name"));
                    rule.setPattern((String) map.get("pattern"));
                    rule.setSeverity((String) map.get("severity"));
                    rule.setOwaspCategory((String) map.get("owasp_category"));
                    rule.setMitreTechnique((String) map.get("mitre_technique"));
                    rules.add(rule);
                }
            }
        } catch (Exception e) {
            // If YAML not found or error, leave empty — DB rules still work
            System.err.println("Warning: Could not load WAF rules from YAML: " + e.getMessage());
        }
        return rules;
    }

    public Optional<WafRule> getRule(String ruleId) {
        return Optional.ofNullable(ruleMap.get(ruleId));
    }

    public List<WafRule> getAllRules() {
        return Collections.unmodifiableList(ruleList);
    }

    public int size() {
        return ruleMap.size();
    }
}