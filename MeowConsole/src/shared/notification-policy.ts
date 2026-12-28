/**
 * Notification Fatigue Control, Batching & DND Quiet-Hours Policy (Stage 5).
 *
 * - Coalesces homogeneous low-priority background completions into a single digest notice
 * - Always elevates L2 approval blockers & terminal errors to high-priority alerts
 * - Honors configurable DND quiet hours (silencing low-priority chatter while keeping L2 badges)
 */

export type NotificationKind = "background_completed" | "l2_approval" | "terminal_error" | "info";

export interface NotificationItem {
  readonly id: string;
  readonly kind: NotificationKind;
  readonly title: string;
  readonly detail?: string;
  readonly createdAt: string;
  readonly read?: boolean;
}

export interface DndSchedule {
  readonly enabled: boolean;
  /** 0-23 inclusive */
  readonly startHour: number;
  /** 0-23 inclusive */
  readonly endHour: number;
}

export interface CollapsedNotification {
  readonly id: string;
  readonly kind: NotificationKind;
  readonly priority: "high" | "normal";
  readonly count: number;
  readonly title: string;
  readonly detail: string;
  readonly mutedByDnd: boolean;
}

export function isInDndWindow(now: Date, dnd: DndSchedule): boolean {
  if (!dnd.enabled) return false;
  const hour = now.getHours();
  if (dnd.startHour === dnd.endHour) return true;
  if (dnd.startHour < dnd.endHour) {
    return hour >= dnd.startHour && hour < dnd.endHour;
  }
  // Overnight window e.g. 22:00 -> 08:00
  return hour >= dnd.startHour || hour < dnd.endHour;
}

export function collapseAndFilterNotifications(
  items: readonly NotificationItem[],
  dnd: DndSchedule,
  now = new Date(),
): {
  readonly visible: CollapsedNotification[];
  readonly suppressedCount: number;
  readonly inDnd: boolean;
} {
  const inDnd = isInDndWindow(now, dnd);
  const highPriority: CollapsedNotification[] = [];
  const bgCompletions: NotificationItem[] = [];
  const infos: NotificationItem[] = [];

  for (const item of items) {
    if (item.kind === "l2_approval" || item.kind === "terminal_error") {
      highPriority.push({
        id: item.id,
        kind: item.kind,
        priority: "high",
        count: 1,
        title: item.title,
        detail: item.detail ?? "",
        mutedByDnd: false,
      });
    } else if (item.kind === "background_completed") {
      bgCompletions.push(item);
    } else {
      infos.push(item);
    }
  }

  let suppressedCount = 0;
  const normalBatch: CollapsedNotification[] = [];

  if (bgCompletions.length > 0) {
    if (inDnd) {
      suppressedCount += bgCompletions.length;
    } else if (bgCompletions.length === 1) {
      const only = bgCompletions[0]!;
      normalBatch.push({
        id: only.id,
        kind: "background_completed",
        priority: "normal",
        count: 1,
        title: only.title,
        detail: only.detail ?? "",
        mutedByDnd: false,
      });
    } else {
      normalBatch.push({
        id: `batch_bg_${bgCompletions.length}`,
        kind: "background_completed",
        priority: "normal",
        count: bgCompletions.length,
        title: `${bgCompletions.length} 个后台任务已完成`,
        detail: bgCompletions
          .slice(0, 3)
          .map((x) => x.title)
          .join(" · "),
        mutedByDnd: false,
      });
    }
  }

  for (const info of infos) {
    if (inDnd) {
      suppressedCount += 1;
    } else {
      normalBatch.push({
        id: info.id,
        kind: "info",
        priority: "normal",
        count: 1,
        title: info.title,
        detail: info.detail ?? "",
        mutedByDnd: false,
      });
    }
  }

  return {
    visible: [...highPriority, ...normalBatch],
    suppressedCount,
    inDnd,
  };
}
