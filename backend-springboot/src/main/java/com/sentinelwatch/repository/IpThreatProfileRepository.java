package com.sentinelwatch.repository;

import com.sentinelwatch.entity.IpThreatProfile;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import java.util.Optional;

@Repository
public interface IpThreatProfileRepository extends JpaRepository<IpThreatProfile, String> {

    Optional<IpThreatProfile> findByIp(String ip);
}