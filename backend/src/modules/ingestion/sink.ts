export interface IngestedEvent {
  readonly sourceId: string;
  readonly sourceType: string;
  readonly receivedAt: string;
  readonly rawEvent: string;
  readonly logOffset?: number;
}

export interface IngestionSink {
  accept(event: IngestedEvent): Promise<void>;
}

export const LABORATORY_SINK_LIMITS = {
  records: 256,
  rawEventBytes: 8 * 1024 * 1024,
} as const;

/** Bounded process-local sink for controlled tests; contents are lost on process exit. */
export class LaboratoryIngestionSink implements IngestionSink {
  private readonly events: IngestedEvent[] = [];
  private rawEventBytes = 0;

  async accept(event: IngestedEvent): Promise<void> {
    const bytes = Buffer.byteLength(event.rawEvent, 'utf8');

    if (
      this.events.length >= LABORATORY_SINK_LIMITS.records ||
      this.rawEventBytes + bytes > LABORATORY_SINK_LIMITS.rawEventBytes
    ) {
      throw new Error('Laboratory ingestion sink capacity exhausted');
    }

    this.events.push(Object.freeze({ ...event }));
    this.rawEventBytes += bytes;
  }

  snapshot(): readonly IngestedEvent[] {
    return this.events.slice();
  }
}
