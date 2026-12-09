package com.portfolio.saas.domain;

import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProjectRepository extends JpaRepository<Project, String> {

    List<Project> findByDeletedAtIsNullOrderByCreatedAtDesc();

    Optional<Project> findByIdAndDeletedAtIsNull(String id);

    long countByDeletedAtIsNull();
}
