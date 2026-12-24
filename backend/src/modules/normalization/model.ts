import { isIP } from 'node:net';
import { z } from 'zod';

export const eventCategories = [
  'connection',
  'authentication',
  'command',
  'file activity',
  'service interaction',
  'other',
] as const;
const utcTimestamp = z.iso.datetime({ precision: 3 });
const ip = z.string().refine((value) => isIP(value) !== 0, 'Invalid IP address');
const port = z.number().int().min(0).max(65535);

// Missing source fields must be explicit nulls, never inferred from receipt time.
export const commonEventSchema = z.strictObject({
  rawEventId: z.uuid(),
  instanceId: z.string().min(1),
  honeypotType: z.string().min(1),
  originalEventType: z.string().min(1).nullable(),
  category: z.enum(eventCategories),
  occurredAt: utcTimestamp.nullable(),
  originalTimestamp: z.string().nullable(),
  receivedAt: utcTimestamp,
  sourceIp: ip.nullable(),
  sourcePort: port.nullable(),
  destinationIp: ip.nullable(),
  destinationPort: port.nullable(),
  protocol: z.string().min(1).nullable(),
  sessionId: z.string().min(1).nullable(),
  message: z.string().nullable(),
  attributes: z.record(z.string(), z.json()),
});
export type CommonEvent = z.infer<typeof commonEventSchema>;
