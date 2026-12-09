package com.sentinelwatch.repository;

import com.sentinelwatch.entity.WafRule;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import java.util.List;
import java.util.Optional;

@Repository
public interface WafRuleRepository extends JpaRepository<WafRule, String> {

    Optional<WafRule> findByRuleId(String ruleId);

    List<WafRule> findByOwaspCategory(String category);

    List<WafRule> findBySeverity(String severity);
}