/**
 * Apache Kafka Event Bus Constants for PPE Microservices
 *
 * Quản lý tập trung:
 * - Kafka Topics cho toàn bộ hệ sinh thái PPE
 * - Consumer Groups cho các microservices vệ tinh
 * - Các hằng số phân loại PPE (Violation Types, Severity, Classes)
 */

export const KAFKA_TOPICS = {
  // Topic cốt lõi: AI Camera Engine bắn sự kiện vi phạm PPE
  PPE_VIOLATION_DETECTED: "ppe.violation.detected",

  // Sự kiện vòng đời sự cố (Transactional Outbox -> Kafka)
  PPE_INCIDENT_CREATED: "ppe.incident.created",
  PPE_INCIDENT_ASSIGNED: "ppe.incident.assigned",
  PPE_INCIDENT_STATUS_CHANGED: "ppe.incident.status_changed",
  PPE_INCIDENT_COMMENTED: "ppe.incident.commented",

  // Sự kiện xử lý và đóng sự cố vi phạm
  PPE_INCIDENT_RESOLVED: "ppe.incident.resolved",

  // Sự kiện đồng bộ xóa công trường / khu vực
  PPE_SITE_DELETED: "ppe.site.deleted",
  PPE_ZONE_DELETED: "ppe.zone.deleted",

  // Dead Letter Queue cho các tin nhắn lỗi / poison pills
  PPE_DEAD_LETTER_QUEUE: "ppe.dead-letter-queue",
} as const;

export type KafkaTopic = (typeof KAFKA_TOPICS)[keyof typeof KAFKA_TOPICS];

export const PPE_VIOLATION_TYPES = {
  NO_HELMET: "NO_HELMET",
  NO_VEST: "NO_VEST",
  NO_BOOTS: "NO_BOOTS",
  NO_GLOVES: "NO_GLOVES",
  NO_GOGGLES: "NO_GOGGLES",
  NO_HARNESS: "NO_HARNESS",
  UNAUTHORIZED_ZONE: "UNAUTHORIZED_ZONE",
  RESTRICTED_AREA: "RESTRICTED_AREA",
} as const;

export type PPEViolationType =
  (typeof PPE_VIOLATION_TYPES)[keyof typeof PPE_VIOLATION_TYPES];

export const PPE_SEVERITY = {
  LOW: "LOW",
  MEDIUM: "MEDIUM",
  HIGH: "HIGH",
  CRITICAL: "CRITICAL",
} as const;

export type PPESeverity = (typeof PPE_SEVERITY)[keyof typeof PPE_SEVERITY];

export const PPE_DETECTION_CLASS = {
  PERSON: "PERSON",
  HARD_HAT: "HARD_HAT",
  SAFETY_VEST: "SAFETY_VEST",
  SAFETY_BOOTS: "SAFETY_BOOTS",
  SAFETY_GLOVES: "SAFETY_GLOVES",
  SAFETY_GOGGLES: "SAFETY_GOGGLES",
  SAFETY_HARNESS: "SAFETY_HARNESS",
} as const;

export type PPEDetectionClass =
  (typeof PPE_DETECTION_CLASS)[keyof typeof PPE_DETECTION_CLASS];

export const KAFKA_CONSUMER_GROUPS = {
  INCIDENT_SERVICE: "ppe-incident-consumer-group",
  CAMERA_SERVICE: "ppe-camera-consumer-group",
  NOTIFICATION_SERVICE: "ppe-notification-consumer-group",
  REPORTING_SERVICE: "ppe-reporting-consumer-group",
  AUDIT_LOGGER: "ppe-audit-consumer-group",
} as const;

export type KafkaConsumerGroup =
  (typeof KAFKA_CONSUMER_GROUPS)[keyof typeof KAFKA_CONSUMER_GROUPS];
