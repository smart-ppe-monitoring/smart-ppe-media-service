import { eventBus, EventBusService } from "../services/event-bus.service";
import { EVENT_NAMES } from "../constants/event.constant";
import { MEDIA_FOLDER } from "../constants/media.constant";
import {
  FileUploadedUnconfirmedPayload,
  UserSoftDeletedPayload,
  EventEnvelope,
} from "../types/event.type";
import { R2Service, r2Service as defaultR2Service } from "../services/r2.service";
import {
  FileRepository,
  fileRepository as defaultFileRepository,
} from "../../modules/files/file.repository";

export class StorageCleanupSubscriber {
  private readonly bus: EventBusService;
  private readonly r2Service: R2Service;
  private readonly fileRepository: FileRepository;
  private readonly trackedUnconfirmedFiles: Map<
    string,
    FileUploadedUnconfirmedPayload
  > = new Map();
  private readonly activeTimers: Set<NodeJS.Timeout> = new Set();
  private periodicCleanupTimer: NodeJS.Timeout | null = null;

  constructor(
    bus?: EventBusService,
    r2ServiceInstance?: R2Service,
    fileRepositoryInstance?: FileRepository,
  ) {
    this.bus = bus || eventBus;
    this.r2Service = r2ServiceInstance || defaultR2Service;
    this.fileRepository = fileRepositoryInstance || defaultFileRepository;
  }

  public register(): void {
    // Consumer: file.uploaded_unconfirmed
    this.bus.subscribe(
      EVENT_NAMES.FILE_UPLOADED_UNCONFIRMED,
      async (envelope: EventEnvelope<FileUploadedUnconfirmedPayload>) => {
        const { fileId, key, bucket, expiresAt } = envelope.payload;
        try {
          this.trackedUnconfirmedFiles.set(fileId, envelope.payload);
          // Giới hạn bộ nhớ đệm
          if (this.trackedUnconfirmedFiles.size > 1000) {
            const firstKey = this.trackedUnconfirmedFiles.keys().next().value;
            if (firstKey) this.trackedUnconfirmedFiles.delete(firstKey);
          }

          console.log(
            `[StorageCleanupSubscriber] 📦 Tracked unconfirmed upload: fileId=${fileId}, key=${key}, bucket=${bucket}, expiresAt=${expiresAt}`,
          );

          // SEC-17: Lên lịch dọn dẹp vật lý trên R2 khi hết hạn URL mà tệp vẫn chưa được confirm
          const expiresAtMs = new Date(expiresAt).getTime();
          const delayMs = Math.max(0, expiresAtMs - Date.now());
          const safeDelay = Math.min(delayMs, 24 * 60 * 60 * 1000);
          const timer = setTimeout(async () => {
            this.activeTimers.delete(timer);
            await this.cleanupExpiredUnconfirmedFile(fileId);
          }, safeDelay);
          if (typeof timer.unref === "function") {
            timer.unref();
          }
          this.activeTimers.add(timer);
        } catch (err: any) {
          console.warn(
            `[StorageCleanupSubscriber] ⚠️ Failed to track unconfirmed upload:`,
            err?.message || err,
          );
        }
      },
    );

    // SEC-63: Subscribe to user.soft_deleted for GDPR Article 17 Right to Erasure compliance
    this.bus.subscribe(
      EVENT_NAMES.USER_SOFT_DELETED,
      async (envelope: EventEnvelope<UserSoftDeletedPayload>) => {
        const { userId } = envelope.payload;
        if (userId) {
          await this.purgeUserMedia(userId);
        }
      },
    );
  }

  /**
   * SEC-63: GDPR Article 17 Right to Erasure
   * Xóa toàn bộ file và blob R2 khi nhận sự kiện user.soft_deleted
   */
  public async purgeUserMedia(userId: string): Promise<number> {
    try {
      if (typeof this.fileRepository.detachUserFromCameraVideos === "function") {
        await this.fileRepository.detachUserFromCameraVideos(userId);
      }

      const rawFiles = await this.fileRepository.findByUserId(userId);
      const files = (rawFiles || []).filter(
        (f: any) =>
          !(
            f?.folder === MEDIA_FOLDER.CAMERA_VIDEOS &&
            f?.isConfirmed !== false
          ),
      );
      if (files.length === 0) return 0;

      const keys = files
        .map((f: { id: string; bucketKey: string }) => f.bucketKey)
        .filter(Boolean);
      if (keys.length > 0 && typeof this.r2Service.deleteFiles === "function") {
        try {
          await this.r2Service.deleteFiles(keys);
        } catch (err: any) {
          console.warn(
            `[StorageCleanupSubscriber] Failed to purge R2 files for deleted user ${userId}:`,
            err?.message || err,
          );
          return 0;
        }
      }

      await this.fileRepository.deleteByUserId(userId);
      console.log(
        `[StorageCleanupSubscriber] 🗑️ Purged ${files.length} media files for deleted user ${userId}`,
      );
      return files.length;
    } catch (err: any) {
      console.error(
        `[StorageCleanupSubscriber] Failed to purge media for user ${userId}:`,
        err?.message || err,
      );
      return 0;
    }
  }

  /**
   * SEC-17: Kiểm tra và xóa vật lý đối tượng trên R2 chỉ khi chắc chắn bản ghi tồn tại với isConfirmed === false.
   * Không bao giờ xóa R2 khi DB lỗi tạm thời hoặc khi tệp đã confirm bị soft-delete (giữ SEC-18 30 ngày).
   */
  public async cleanupExpiredUnconfirmedFile(fileId: string): Promise<boolean> {
    const payload = this.trackedUnconfirmedFiles.get(fileId);
    if (!payload) return false;

    try {
      const lookup =
        typeof this.fileRepository.findByIdIncludingDeleted === "function"
          ? this.fileRepository.findByIdIncludingDeleted.bind(this.fileRepository)
          : this.fileRepository.findById.bind(this.fileRepository);

      // Tuyệt đối không dùng .catch(() => null): nếu DB lỗi phải vào catch và giữ nguyên R2 blob
      const file = await lookup(fileId);
      if (!file) {
        this.trackedUnconfirmedFiles.delete(fileId);
        return false;
      }

      if (file.isConfirmed !== false) {
        this.trackedUnconfirmedFiles.delete(fileId);
        return true;
      }

      // Cô lập nguyên tử trước khi xóa vật lý trên R2 để chống race với confirmUpload đồng thời
      if (
        (file as any).deletedAt == null &&
        typeof this.fileRepository.claimExpiredUnconfirmedForCleanup === "function"
      ) {
        const claimed =
          await this.fileRepository.claimExpiredUnconfirmedForCleanup(fileId);
        if (!claimed) {
          const rechecked = await lookup(fileId);
          if (!rechecked || rechecked.isConfirmed !== false) {
            this.trackedUnconfirmedFiles.delete(fileId);
            return Boolean(rechecked?.isConfirmed);
          }
        }
      }

      const keyToDelete = file.bucketKey || payload.key;
      try {
        await this.r2Service.deleteFile(keyToDelete);
      } catch (r2Err: any) {
        console.warn(
          `[StorageCleanupSubscriber] Failed to delete abandoned R2 object ${keyToDelete}:`,
          r2Err?.message || r2Err,
        );
        return false;
      }

      if (typeof this.fileRepository.hardDeleteUnconfirmed === "function") {
        await this.fileRepository.hardDeleteUnconfirmed([fileId]).catch(() => {});
      } else {
        await this.fileRepository.hardDeleteMany([fileId]).catch(() => {});
      }

      this.trackedUnconfirmedFiles.delete(fileId);
      return true;
    } catch (err: any) {
      console.warn(
        `[StorageCleanupSubscriber] Error during cleanup of unconfirmed file ${fileId}:`,
        err?.message || err,
      );
      return false;
    }
  }

  public getTrackedFiles(): FileUploadedUnconfirmedPayload[] {
    return Array.from(this.trackedUnconfirmedFiles.values());
  }

  /**
   * Quét định kỳ các bản ghi chưa confirm quá hạn trong CSDL để tự phục hồi sau restart.
   */
  public startPeriodicCleanup(
    intervalMs: number = 15 * 60 * 1000,
    unconfirmedMaxAgeMs: number = 60 * 60 * 1000,
  ): NodeJS.Timeout {
    if (this.periodicCleanupTimer) {
      clearInterval(this.periodicCleanupTimer);
    }
    this.periodicCleanupTimer = setInterval(() => {
      void this.cleanupStaleUnconfirmedInDb(unconfirmedMaxAgeMs);
    }, intervalMs);
    if (typeof this.periodicCleanupTimer.unref === "function") {
      this.periodicCleanupTimer.unref();
    }
    return this.periodicCleanupTimer;
  }

  public stopPeriodicCleanup(): void {
    if (this.periodicCleanupTimer) {
      clearInterval(this.periodicCleanupTimer);
      this.periodicCleanupTimer = null;
    }
  }

  public async cleanupStaleUnconfirmedInDb(
    unconfirmedMaxAgeMs: number = 60 * 60 * 1000,
  ): Promise<number> {
    if (typeof this.fileRepository?.findUnconfirmedOlderThan !== "function") {
      return 0;
    }
    try {
      const cutoff = new Date(Date.now() - unconfirmedMaxAgeMs);
      const stale = await this.fileRepository.findUnconfirmedOlderThan(cutoff, 50);
      if (!stale || stale.length === 0) return 0;

      const ids = stale.map((item) => item.id);
      const keys = stale.map((item) => item.bucketKey).filter(Boolean);
      if (typeof this.fileRepository.markCleanupPending === "function") {
        await this.fileRepository.markCleanupPending(ids);
      }
      if (keys.length > 0 && typeof this.r2Service?.deleteFiles === "function") {
        await this.r2Service.deleteFiles(keys);
      }
      if (typeof this.fileRepository.hardDeleteUnconfirmed === "function") {
        await this.fileRepository.hardDeleteUnconfirmed(ids);
      } else if (typeof this.fileRepository.hardDeleteMany === "function") {
        await this.fileRepository.hardDeleteMany(ids);
      }
      return ids.length;
    } catch (err: any) {
      console.warn(
        "[StorageCleanupSubscriber] Periodic unconfirmed cleanup failed:",
        err?.message || err,
      );
      return 0;
    }
  }

  public clear(): void {
    this.stopPeriodicCleanup();
    for (const timer of this.activeTimers) {
      clearTimeout(timer);
    }
    this.activeTimers.clear();
    this.trackedUnconfirmedFiles.clear();
  }
}

export const storageCleanupSubscriber = new StorageCleanupSubscriber();
