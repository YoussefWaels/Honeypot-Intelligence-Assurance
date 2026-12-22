import type { RawEnvelope } from '../database/repository.js';
import type { CommonEvent } from './model.js';

// Adapters use the authenticated envelope for attribution, never payload claims.
export type NormalizationOutcome =
  | { status: 'normalized'; event: CommonEvent }
  | { status: 'malformed'; reason: string }
  | { status: 'unsupported'; reason: string };

export interface EventAdapter {
  normalize(raw: Readonly<RawEnvelope>): NormalizationOutcome;
}
