class UserProfile {
  final String id;
  final String username;
  final String email;
  final String role;

  const UserProfile({
    required this.id,
    required this.username,
    required this.email,
    required this.role,
  });

  factory UserProfile.fromJson(Map<String, dynamic> json) => UserProfile(
        id: json['id'] as String,
        username: json['username'] as String,
        email: json['email'] as String,
        role: json['role'] as String,
      );
}

class DashboardStats {
  final int totalScans;
  final int completedScans;
  final int runningScans;
  final int failedScans;
  final int totalVulnerabilities;
  final int criticalFindings;
  final int highFindings;
  final int mediumFindings;
  final int lowFindings;
  final int infoFindings;
  final int confirmedFindings;
  final int suspectedFindings;

  const DashboardStats({
    required this.totalScans,
    required this.completedScans,
    required this.runningScans,
    required this.failedScans,
    required this.totalVulnerabilities,
    required this.criticalFindings,
    required this.highFindings,
    required this.mediumFindings,
    required this.lowFindings,
    required this.infoFindings,
    required this.confirmedFindings,
    required this.suspectedFindings,
  });

  factory DashboardStats.fromJson(Map<String, dynamic> json) => DashboardStats(
        totalScans: (json['total_scans'] ?? 0) as int,
        completedScans: (json['completed_scans'] ?? 0) as int,
        runningScans: (json['running_scans'] ?? 0) as int,
        failedScans: (json['failed_scans'] ?? 0) as int,
        totalVulnerabilities: (json['total_vulnerabilities'] ?? 0) as int,
        criticalFindings: (json['critical_findings'] ?? 0) as int,
        highFindings: (json['high_findings'] ?? 0) as int,
        mediumFindings: (json['medium_findings'] ?? 0) as int,
        lowFindings: (json['low_findings'] ?? 0) as int,
        infoFindings: (json['info_findings'] ?? 0) as int,
        confirmedFindings: (json['confirmed_findings'] ?? 0) as int,
        suspectedFindings: (json['suspected_findings'] ?? 0) as int,
      );
}

class ScanSummary {
  final String id;
  final String targetType;
  final String displayName;
  final String status;
  final int currentStage;
  final String stageLabel;
  final int progressPct;
  final int totalFindings;
  final int criticalCount;
  final int highCount;
  final double overallRiskScore;
  final String createdAt;

  const ScanSummary({
    required this.id,
    required this.targetType,
    required this.displayName,
    required this.status,
    required this.currentStage,
    required this.stageLabel,
    required this.progressPct,
    required this.totalFindings,
    required this.criticalCount,
    required this.highCount,
    required this.overallRiskScore,
    required this.createdAt,
  });

  factory ScanSummary.fromJson(Map<String, dynamic> json) => ScanSummary(
        id: json['id'] as String,
        targetType: json['target_type'] as String,
        displayName: json['display_name'] as String,
        status: json['status'] as String,
        currentStage: (json['current_stage'] ?? 0) as int,
        stageLabel: (json['stage_label'] ?? '') as String,
        progressPct: (json['progress_pct'] ?? 0) as int,
        totalFindings: (json['total_findings'] ?? 0) as int,
        criticalCount: (json['critical_count'] ?? 0) as int,
        highCount: (json['high_count'] ?? 0) as int,
        overallRiskScore: ((json['overall_risk_score'] ?? 0) as num).toDouble(),
        createdAt: (json['created_at'] ?? '') as String,
      );
}

class VulnerabilityFinding {
  final String id;
  final String title;
  final String category;
  final String? cweId;
  final String? cveId;
  final String? owaspCategory;
  final String severity;
  final double? cvssScore;
  final double? aiConfidence;
  final String detectionMethod;
  final String affectedLocation;
  final int? lineNumber;
  final String description;
  final String evidence;
  final String impact;
  final String validationStatus;
  final String remediation;

  const VulnerabilityFinding({
    required this.id,
    required this.title,
    required this.category,
    this.cweId,
    this.cveId,
    this.owaspCategory,
    required this.severity,
    this.cvssScore,
    this.aiConfidence,
    required this.detectionMethod,
    required this.affectedLocation,
    this.lineNumber,
    required this.description,
    required this.evidence,
    required this.impact,
    required this.validationStatus,
    required this.remediation,
  });

  factory VulnerabilityFinding.fromJson(Map<String, dynamic> json) =>
      VulnerabilityFinding(
        id: json['id'] as String,
        title: json['title'] as String,
        category: json['category'] as String,
        cweId: json['cwe_id'] as String?,
        cveId: json['cve_id'] as String?,
        owaspCategory: json['owasp_category'] as String?,
        severity: json['severity'] as String,
        cvssScore: (json['cvss_score'] as num?)?.toDouble(),
        aiConfidence: (json['ai_confidence'] as num?)?.toDouble(),
        detectionMethod: json['detection_method'] as String,
        affectedLocation: json['affected_location'] as String,
        lineNumber: json['line_number'] as int?,
        description: json['description'] as String,
        evidence: json['evidence'] as String,
        impact: json['impact'] as String,
        validationStatus: json['validation_status'] as String,
        remediation: json['remediation'] as String,
      );
}
