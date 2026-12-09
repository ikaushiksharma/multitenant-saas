package com.portfolio.saas.api;

import com.portfolio.saas.domain.Project;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/projects")
public class ProjectController {

    private final ProjectService projects;

    public ProjectController(ProjectService projects) {
        this.projects = projects;
    }

    @GetMapping
    public List<ProjectResponse> list() {
        return projects.list().stream().map(ProjectResponse::from).toList();
    }

    @GetMapping("/{id}")
    public ProjectResponse get(@PathVariable String id) {
        return ProjectResponse.from(projects.get(id));
    }

    @PostMapping
    public ResponseEntity<ProjectResponse> create(@Valid @RequestBody ProjectRequest request) {
        var project = projects.create(request.name(), request.description());
        return ResponseEntity.status(HttpStatus.CREATED).body(ProjectResponse.from(project));
    }

    @PutMapping("/{id}")
    public ProjectResponse update(@PathVariable String id, @Valid @RequestBody ProjectRequest request) {
        return ProjectResponse.from(projects.update(id, request.name(), request.description()));
    }

    @PostMapping("/{id}/archive")
    public ProjectResponse archive(@PathVariable String id) {
        return ProjectResponse.from(projects.archive(id));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id) {
        projects.delete(id);
        return ResponseEntity.noContent().build();
    }

    public record ProjectRequest(
            @NotBlank @Size(max = 255) String name,
            @Size(max = 4000) String description) {
    }

    public record ProjectResponse(
            String id,
            String name,
            String description,
            String status,
            String createdBy,
            Instant createdAt) {

        static ProjectResponse from(Project project) {
            return new ProjectResponse(
                    project.getId(), project.getName(), project.getDescription(),
                    project.getStatus(), project.getCreatedBy(), project.getCreatedAt());
        }
    }
}
